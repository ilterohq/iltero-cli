"""The statuses the transport maps to an error: which exit each gives and that none is sent again."""

from __future__ import annotations

import pytest

from iltero.cloud.credentials import RunToken
from iltero.cloud.transport_errors import NotStoredError, RefusedError, ServerDefectError
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import RUN_TOKEN_VALUE, Recorder, json_response
from tests.unit.cloud.test_transport import _probe


class TestErrorStatuses:
    @pytest.mark.parametrize("status", [400, 403, 411, 422])
    def test_a_status_that_means_the_cli_sent_something_wrong_is_a_defect(
        self, status: int, run_token: RunToken
    ) -> None:
        recorder = Recorder(json_response(status, {"detail": "no"}))
        with pytest.raises(ServerDefectError):
            _probe(recorder, run_token)
        assert len(recorder.requests) == 1

    def test_a_request_the_server_says_is_too_large_is_invalid_input_and_not_sent_again(
        self, run_token: RunToken
    ) -> None:
        recorder = Recorder(json_response(413, {"detail": "too large"}))
        with pytest.raises(InvalidInputError, match="larger than it accepts") as caught:
            _probe(recorder, run_token)
        assert len(recorder.requests) == 1
        assert caught.value.code == ExitCode.INVALID_INPUT

    def test_a_refusal_is_not_stored_and_not_sent_again(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(401, {"detail": "Unauthorized"}))
        with pytest.raises(RefusedError) as caught:
            _probe(recorder, run_token)
        assert len(recorder.requests) == 1
        assert RUN_TOKEN_VALUE not in caught.value.message

    def test_a_status_the_route_does_not_list_is_not_stored(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(418, {}))
        with pytest.raises(NotStoredError, match="does not handle"):
            _probe(recorder, run_token)

    def test_a_server_fault_is_not_stored(self, run_token: RunToken) -> None:
        recorder = Recorder(json_response(500, {"secret": RUN_TOKEN_VALUE}))
        with pytest.raises(NotStoredError, match="status 500") as caught:
            _probe(recorder, run_token)
        assert RUN_TOKEN_VALUE not in caught.value.message
