"""A job whose identity token came from ``ILTERO_ID_TOKEN``: it has one unit and can ask for no further run token."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from iltero.cloud.iac.runtime_answers import UnitStatus
from iltero.cloud.iac.runtime_time_and_tokens import TOKEN_RENEWAL_MARGIN_SECONDS
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.conftest import as_the_tracked_samples  # noqa: F401 - a fixture
from tests.unit.cloud.conftest import IDENTITY_TOKEN_VALUE
from tests.unit.cloud.iac.runtime_server import JOB, LIFETIME_SECONDS, Answer, Rig, rig

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")

_ENDED = (
    "The run token has ended and cannot be renewed with ILTERO_ID_TOKEN. Run the job where it can ask its CI system "
    "for a token."
)


@pytest.fixture
def given_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Rig:
    built = rig(monkeypatch, tmp_path)
    built.environ = {name: value for name, value in JOB.items() if not name.startswith("ACTIONS_")}
    built.environ["ILTERO_ID_TOKEN"] = IDENTITY_TOKEN_VALUE
    built.one_unit = True
    return built


def _passing(given: Rig, seconds: float, answer: Answer) -> Answer:
    def after(request: httpx.Request) -> httpx.Response:
        found = answer(request)
        given.clock.now += seconds
        return found

    return after


@pytest.mark.parametrize("route", ["on_file", "on_record"])
def test_a_token_near_its_end_is_still_used(given_token: Rig, route: str) -> None:
    near = LIFETIME_SECONDS - TOKEN_RENEWAL_MARGIN_SECONDS
    answer = getattr(given_token.server, "receipt" if route == "on_file" else "pending")
    setattr(given_token.server, route, _passing(given_token, near / 5 if route == "on_file" else near, answer))
    result = given_token.upload()
    assert [unit.status for unit in result.units] == [UnitStatus.ACCEPTED], result.units[0].sentence
    assert given_token.server.asked.count("token") == 0


def test_a_token_that_ends_while_sending_stops_the_unit_with_exit_7(given_token: Rig) -> None:
    given_token.server.on_file = _passing(given_token, LIFETIME_SECONDS, given_token.server.receipt)
    [unit] = given_token.upload().units
    assert (unit.status, unit.exit_code) == (UnitStatus.NOT_SENT, ExitCode.RECORD_NOT_SAVED)
    assert _ENDED in unit.sentence


def test_a_token_that_ends_while_polling_leaves_no_answer_with_exit_7(given_token: Rig) -> None:
    given_token.server.on_record = _passing(given_token, LIFETIME_SECONDS, given_token.server.pending)
    [unit] = given_token.upload().units
    assert (unit.status, unit.exit_code) == (UnitStatus.NO_ANSWER, ExitCode.RECORD_NOT_SAVED)
    assert unit.sentence.endswith(_ENDED)
