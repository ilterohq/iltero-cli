"""What the sending of a runtime check and the waiting for its answers share: the time limit and the run tokens."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Final

from iltero_schemas.change_types import IAC_RUNTIME_CHECK

from iltero.assurance.run.origin import RunTerms
from iltero.cloud.iac.runtime_session import (
    NeedsOwnIdentityTokensError,
    RuntimeRun,
    UnitToken,
    ask_for_unit_token,
)
from iltero.cloud.session import served_change_run
from iltero.cloud.transport_errors import DeadlinePassedError, NotStoredError, RetryLaterError, ServerBusyError

# The CLI gives up after this long without the server taking anything more or answering anything.
NO_NEW_ANSWER_DEADLINE_SECONDS: Final = 30 * 60
# How long the CLI waits before it tries again when the server was unavailable or could not be reached.
UNAVAILABLE_RETRY_WAIT_SECONDS: Final = 15.0
# A run token with less than this left is replaced before it is used.
TOKEN_RENEWAL_MARGIN_SECONDS: Final = 5 * 60
_CANNOT_BE_RENEWED: Final = (
    "The run token has ended and cannot be renewed with ILTERO_ID_TOKEN. Run the job where it can ask its CI system "
    "for a token."
)


def wait_after(failure: NotStoredError) -> float:
    """How long to wait before trying again after ``failure``.

    It is the wait ``failure`` carries from the server, and never less than the CLI's own wait.
    """
    asked = failure.wait if isinstance(failure, ServerBusyError | RetryLaterError) else 0.0
    return max(asked, UNAVAILABLE_RETRY_WAIT_SECONDS)


class Deadline:
    """The time the CLI still waits. Every answer of the server that moves the check on starts it again."""

    def __init__(self, clock: Callable[[], float], sleep: Callable[[float], None]) -> None:
        self._clock = clock
        self._sleep = sleep
        self.restart()

    def restart(self) -> None:
        self._end = self._clock() + NO_NEW_ANSWER_DEADLINE_SECONDS

    @property
    def remaining(self) -> float:
        return max(0.0, self._end - self._clock())

    @property
    def passed(self) -> bool:
        return self.remaining == 0.0

    def sleep(self, seconds: float) -> None:
        """Wait ``seconds`` before trying again. Raise instead when the wait would end after the deadline."""
        if seconds > self.remaining:
            minutes = NO_NEW_ANSWER_DEADLINE_SECONDS // 60
            raise DeadlinePassedError(
                f"The CLI stopped trying, because the server took nothing new for about {minutes} minutes."
            )
        self._sleep(seconds)

    def pause(self, seconds: float) -> None:
        """Wait ``seconds``, or only as long as the deadline leaves."""
        self._sleep(min(seconds, self.remaining))


def run_terms_of(run: RuntimeRun, found: UnitToken) -> RunTerms:
    """What the server fixed in the answer that gave ``found``, as the check reads it."""
    served = served_change_run(
        found.answer, scans_read_by=IAC_RUNTIME_CHECK, scanner_check_mapping=run.scanner_check_mapping
    )
    return RunTerms(served, advisory=False)


class UnitTokens:
    """The run token of each unit, replaced when it is near its end.

    ``clock`` is the monotonic clock the tokens' ``asked_at`` was read from.
    """

    def __init__(self, environ: Mapping[str, str], run: RuntimeRun, clock: Callable[[], float]) -> None:
        self._environ = environ
        self._run = run
        self._clock = clock
        first = run.first_unit_token
        self._tokens = {first.unit: first}
        self.warnings: list[str] = [] if first.warning is None else [first.warning]

    def token(self, unit: str) -> UnitToken:
        """A token of ``unit`` with time left. Ask for one when the CLI holds none, or one near its end.

        A job whose identity token came from ``ILTERO_ID_TOKEN`` cannot ask for another run token. It keeps the one it
        holds until that one ends.
        """
        held = self._tokens.get(unit)
        if held is not None and not self.needs_renewal(held):
            return held
        try:
            found = ask_for_unit_token(self._environ, self._run, unit)
        except NeedsOwnIdentityTokensError:
            if held is None:
                raise
            if self._seconds_left(held) > 0:
                return held
            raise NotStoredError(_CANNOT_BE_RENEWED) from None
        self._tokens[unit] = found
        if found.warning is not None and found.warning not in self.warnings:
            self.warnings.append(found.warning)
        return found

    def needs_renewal(self, held: UnitToken) -> bool:
        """Whether ``held`` is near its end."""
        return self._seconds_left(held) <= TOKEN_RENEWAL_MARGIN_SECONDS

    def _seconds_left(self, held: UnitToken) -> float:
        answer = held.answer
        lifetime = datetime.fromisoformat(answer.expires_at) - datetime.fromisoformat(answer.server_time)
        return held.asked_at + lifetime.total_seconds() - self._clock()
