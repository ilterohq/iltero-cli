"""Waiting for the server's answers to the records of a runtime check that were sent.

The CLI asks for each waiting record once in a round, and waits between rounds. A server that is busy or cannot be
reached leaves the record waiting. A record that has no final answer when the deadline passes is reported as having no
answer. The server may still accept it.

The server's final answer to each record is kept in a file under the unit's folder.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.run.layout import OutLayout
from iltero.cloud.iac.runtime_answers import UnitStatus, UnitUpload, check_pending, result_of_answer
from iltero.cloud.iac.runtime_models import RuntimeRecordAnswer, RuntimeRecordPending
from iltero.cloud.iac.runtime_routes import GET_RUNTIME_RECORD_ANSWER
from iltero.cloud.iac.runtime_time_and_tokens import (
    NO_NEW_ANSWER_DEADLINE_SECONDS,
    Deadline,
    UnitTokens,
    wait_after,
)
from iltero.cloud.receipts import RECEIPTS_DIR, keep_answer
from iltero.cloud.status_answers import MAX_RETRY_WAIT_SECONDS
from iltero.cloud.transport import Answered, Transport
from iltero.cloud.transport_errors import (
    DeadlinePassedError,
    NotFoundError,
    RetryLaterError,
    UnavailableError,
)
from iltero.core.exceptions import IlteroError
from iltero.core.exit_codes import ExitCode, highest

# What a caller is told as soon as a unit's status is known: the unit and the status.
OnUnitStatus = Callable[[str, UnitStatus], None]

_RecordAnswered = Answered[RuntimeRecordAnswer, RuntimeRecordPending]


@dataclass(frozen=True)
class SentRecord:
    """A record the server received and has not answered for good."""

    unit: str
    record_digest: str
    # The server's id of the upload, from its first answer.
    submission_id: str | None = None
    # The seconds to wait before asking again.
    wait: float = 0.0
    # What the last request for an answer said when it failed, or nothing when it did not.
    last_failure: str = ""


def no_answer(
    unit: str,
    submission_id: str | None,
    why: str,
    code: ExitCode = ExitCode.RECORD_NOT_SAVED,
    *,
    may_still_be_accepted: bool = True,
) -> UnitUpload:
    """A unit whose record may have reached the server, with no answer the CLI can rely on."""
    named = "" if submission_id is None else f" (upload {submission_id})"
    said = f"The CLI has no answer it can rely on for the record{named}."
    if may_still_be_accepted:
        said = f"{said} The server may still accept it, or may have accepted it already."
    return UnitUpload(
        unit, UnitStatus.NO_ANSWER, submission_id, f"{said} {why}", code, may_still_be_accepted=may_still_be_accepted
    )


class WaitingRecords:
    """The records that wait for an answer, and what became of every unit."""

    def __init__(
        self, transport: Transport, tokens: UnitTokens, deadline: Deadline, out_dir: Path, on_answer: OnUnitStatus
    ) -> None:
        self._transport = transport
        self._tokens = tokens
        self._deadline = deadline
        self._out_dir = out_dir
        self._on_answer = on_answer
        self._waiting: dict[str, SentRecord] = {}
        self.results: dict[str, UnitUpload] = {}

    @property
    def any_waiting(self) -> bool:
        """Whether a record still waits for the server's answer."""
        return bool(self._waiting)

    def settle(self, result: UnitUpload) -> None:
        """Take ``result`` as what became of its unit."""
        self.results[result.unit] = result
        self._waiting.pop(result.unit, None)
        self._on_answer(result.unit, result.status)

    def take(self, record: SentRecord, answered: _RecordAnswered, route: str) -> None:
        """Keep the record waiting, or settle its unit, by the server's answer at the route ``route``.

        An answer that does not fit what was sent ends the waiting for this record.
        """
        not_kept = None
        try:
            if answered.other is not None:
                pending = answered.other
                check_pending(pending, record.record_digest, record.submission_id)
                self._waiting[record.unit] = replace(
                    record, submission_id=pending.submission_id, wait=pending.retry_after_seconds, last_failure=""
                )
                return
            if answered.answer is None:
                raise AssertionError("unreachable: an answer is final or pending")
            # Kept before it is checked, so an answer that does not fit is on disk too.
            not_kept = self._keep(record.unit, route, answered.answer)
            result = result_of_answer(record.unit, answered.answer, record.record_digest, record.submission_id)
        except IlteroError as exc:
            result = no_answer(record.unit, record.submission_id, exc.message, exc.code)
        else:
            self._deadline.restart()
        if not_kept is not None:
            code = highest([result.exit_code, ExitCode.RECORD_NOT_SAVED])
            result = replace(result, sentence=f"{result.sentence} {not_kept}", exit_code=code)
        self.settle(result)

    def for_the_answers(self) -> None:
        """Ask until every record has an answer or the deadline passes. Each is asked for at least once."""
        asked: set[str] = set()
        while self._waiting:
            longest = max(record.wait for record in self._waiting.values())
            self._deadline.pause(min(longest, MAX_RETRY_WAIT_SECONDS))
            for record in list(self._waiting.values()):
                # Past the deadline only a record that was never asked for is still asked for.
                if not (self._deadline.passed and record.unit in asked):
                    asked.add(record.unit)
                    self._ask(record)
            if self._deadline.passed:
                minutes = NO_NEW_ANSWER_DEADLINE_SECONDS // 60
                why = f"The CLI stopped waiting, because {minutes} minutes passed with no final answer."
                for record in list(self._waiting.values()):
                    said = f"{why} {record.last_failure}".strip()
                    self.settle(no_answer(record.unit, record.submission_id, said))

    def _ask(self, record: SentRecord) -> None:
        try:
            answered = self._transport.answered(
                GET_RUNTIME_RECORD_ANSWER,
                self._tokens.token(record.unit).token,
                path={"submission_id": str(record.submission_id)},
            )
        except (UnavailableError, RetryLaterError) as exc:
            self._keep_waiting(record, exc.message, wait_after(exc))
        except DeadlinePassedError as exc:
            self._keep_waiting(record, exc.last_failure or record.last_failure, wait_after(exc))
        except NotFoundError as exc:
            self.settle(
                no_answer(record.unit, record.submission_id, exc.message, exc.code, may_still_be_accepted=False)
            )
        except IlteroError as exc:
            self.settle(no_answer(record.unit, record.submission_id, exc.message, exc.code))
        except OSError as exc:
            self.settle(no_answer(record.unit, record.submission_id, file_failure(exc)))
        else:
            self.take(record, answered, GET_RUNTIME_RECORD_ANSWER.name)

    def _keep_waiting(self, record: SentRecord, failure: str, wait: float) -> None:
        self._waiting[record.unit] = replace(record, wait=wait, last_failure=failure)

    def _keep(self, unit: str, route: str, answer: RuntimeRecordAnswer) -> str | None:
        """Keep the server's final answer in a file. Returns what to say when that failed."""
        receipts = OutLayout(self._out_dir, unit).stage_dir(Stage.RUNTIME) / RECEIPTS_DIR
        try:
            keep_answer(receipts, route, answer, answer.submission_id)
        except IlteroError as exc:
            return f"The CLI could not keep the server's answer in a file. {exc.message}"
        except OSError as exc:
            return f"The CLI could not keep the server's answer in a file. {file_failure(exc)}"
        return None


def file_failure(exc: OSError) -> str:
    """What to say of a local file the CLI could not read or write. It names no path."""
    return f"The CLI could not read or write a file ({exc.strerror or type(exc).__name__})."
