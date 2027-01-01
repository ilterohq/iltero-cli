"""Sending the files and the record of each unit of a runtime check, then waiting for the server's answers.

``upload_runtime_check`` takes the units of a prepared check in turn. For each it asks for the unit's run token, writes
the unit's record with that token's time, sends the files the record names, and sends the record. A token near its end
is replaced, and the record is then written again before it is sent. Only after every record was sent does the CLI wait
for the answers.

When one unit fails, the CLI still sends the other units. A server that is unavailable for now is tried again. A
failure of the run itself, such as a refused token, stops the sending. The answers to the records already sent are
still waited for, and the records of the units not sent are written under ``--out``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.record_package import MAX_MEMBER_BYTES, read_record
from iltero.assurance.iac.runtime.check.run_words import listed_lines
from iltero.assurance.iac.runtime.check.tracked import PreparedRuntimeCheck, UnitTerms
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage import AssureOutcome
from iltero.cloud.iac.runtime_answers import RuntimeUpload, UnitStatus, UnitUpload, check_receipt
from iltero.cloud.iac.runtime_files import RecordFile, files_of, read_file
from iltero.cloud.iac.runtime_models import RuntimeFileQuery, RuntimeRecordAnswer, RuntimeRecordPending
from iltero.cloud.iac.runtime_routes import UPLOAD_RUNTIME_FILE, UPLOAD_RUNTIME_RECORD
from iltero.cloud.iac.runtime_session import RuntimeRun, UnitToken
from iltero.cloud.iac.runtime_time_and_tokens import (
    NO_NEW_ANSWER_DEADLINE_SECONDS,
    Deadline,
    UnitTokens,
    run_terms_of,
    wait_after,
)
from iltero.cloud.iac.runtime_wait import (
    OnUnitStatus,
    SentRecord,
    WaitingRecords,
    file_failure,
    no_answer,
)
from iltero.cloud.transport import Answered, Transport
from iltero.cloud.transport_errors import (
    ConflictError,
    DeadlinePassedError,
    NotStoredError,
    OutcomeUnknownError,
    RetryLaterError,
    ServerDefectError,
    UnavailableError,
    UnreadableAnswerError,
)
from iltero.core.exceptions import (
    EvaluatorError,
    IlteroError,
    IntegrityError,
    InvalidInputError,
    RecordNotSavedError,
)
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import read_capped

# The failures that say something of one unit only. Every other failure stops the sending of further units.
_OF_ONE_UNIT = (ConflictError, IntegrityError, ServerDefectError, InvalidInputError, EvaluatorError, UnavailableError)

_RecordAnswered = Answered[RuntimeRecordAnswer, RuntimeRecordPending]


class _RecordMayHaveArrivedError(Exception):
    """Sending a unit's record ended without an answer, and the record may be at the server. ``failure`` is why."""

    def __init__(self, failure: IlteroError) -> None:
        super().__init__(failure.message)
        self.failure = failure


class _TokenIntegrityError(IntegrityError):
    """A run token, or what came with it, does not belong to this run. It is a failure of the run, not of one unit."""


def upload_runtime_check(
    environ: Mapping[str, str],
    run: RuntimeRun,
    check: PreparedRuntimeCheck,
    *,
    out_dir: Path,
    on_answer: OnUnitStatus,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    on_waiting: Callable[[int], None],
) -> RuntimeUpload:
    """Write and send every unit of ``check``, a check prepared in ``out_dir`` for ``run``, and wait for the answers.

    ``on_answer`` is told each unit's status as soon as it is known. ``clock`` is a monotonic clock in seconds, the one
    the run's tokens were timed with, and ``sleep`` waits. ``on_waiting`` is told when every record that will be sent
    was sent and an answer is still to come, with the minutes without a new answer after which the CLI stops.

    Call it inside the context of the prepared check. A failure of the server, of the network, of a check or of a local
    file is reported in the result. An error that ``on_answer`` raises is not caught.
    """
    deadline = Deadline(clock, sleep)
    tokens = UnitTokens(environ, run, clock)
    order = check.units
    written: dict[str, AssureOutcome] = {}
    with Transport(run.api_url, environ, sleep=deadline.sleep) as transport:
        waiting = WaitingRecords(transport, tokens, deadline, out_dir, on_answer)
        sender = _Sender(transport, run, check, out_dir, tokens, deadline, written)
        stopped: str | None = None
        for unit in order:
            if stopped is not None:
                why = (
                    f"The record was not sent, because the CLI stopped sending after an earlier unit failed. {stopped}"
                )
                waiting.settle(_not_sent(unit, why))
                continue
            stopped = sender.send(unit, waiting)
        _write_the_rest(run, check, written, waiting)
        if waiting.any_waiting:
            on_waiting(NO_NEW_ANSWER_DEADLINE_SECONDS // 60)
        waiting.for_the_answers()
    units = tuple(_ranked(waiting.results[unit]) for unit in order)
    return RuntimeUpload(
        units=units,
        exit_code=highest(unit.exit_code for unit in units),
        advice=_advice(units),
        warnings=tuple(tokens.warnings),
        written=written,
    )


class _Sender:
    """Sends one unit at a time."""

    def __init__(
        self,
        transport: Transport,
        run: RuntimeRun,
        check: PreparedRuntimeCheck,
        out_dir: Path,
        tokens: UnitTokens,
        deadline: Deadline,
        written: dict[str, AssureOutcome],
    ) -> None:
        self._transport = transport
        self._run = run
        self._check = check
        self._out_dir = out_dir
        self._tokens = tokens
        self._deadline = deadline
        self._written = written

    def send(self, unit: str, waiting: WaitingRecords) -> str | None:
        """Write the unit's record, send its files and then the record, and hand what came of it to ``waiting``.

        Returns why the sending of further units stops, or ``None`` when it goes on.
        """
        try:
            record, answered = self._send(unit)
        except _RecordMayHaveArrivedError as exc:
            failure = exc.failure
            waiting.settle(no_answer(unit, None, failure.message, failure.code))
            return None if _is_of_one_unit(failure) else failure.message
        except IlteroError as exc:
            waiting.settle(_not_sent(unit, f"The record was not sent. {exc.message}", exc.code))
            return None if _is_of_one_unit(exc) else exc.message
        except OSError as exc:
            waiting.settle(_not_sent(unit, f"The record was not sent. {file_failure(exc)}"))
            return None
        waiting.take(record, answered, UPLOAD_RUNTIME_RECORD.name)
        return None

    def _send(self, unit: str) -> tuple[SentRecord, _RecordAnswered]:
        """The record sent, with the server's first answer."""
        token = self._token(unit)
        car, record = self._write(unit, token)
        for file in files_of(car):
            self._send_file(unit, file)
        record, answered = self._send_record(unit, token, car, record)
        self._deadline.restart()
        return SentRecord(unit, digest(record)), answered

    def _send_record(self, unit: str, token: UnitToken, car: CAR, record: bytes) -> tuple[bytes, _RecordAnswered]:
        """Send the record until the server answers. Returns the bytes sent with the answer.

        While no attempt may have arrived, a token near its end is replaced and the record written again.
        """
        while True:
            held = self._token(unit)
            if held is not token:
                token = held
                car, record = self._write(unit, token)
            try:
                return record, self._post(token, car)
            except IlteroError as exc:
                if _may_have_arrived(exc):
                    return record, self._send_the_same_again(token, car, exc)
                if not isinstance(exc, UnavailableError):
                    raise
                self._try_later(exc)

    def _send_the_same_again(self, token: UnitToken, car: CAR, failure: IlteroError) -> _RecordAnswered:
        """The record may have arrived. From here only the same record is sent, with the same token.

        The server answers the same bytes alike, and a record written again could differ from the one that arrived.
        """
        while isinstance(failure, UnavailableError):
            try:
                self._try_later(failure)
                if self._tokens.needs_renewal(token):
                    break
                return self._post(token, car)
            except IlteroError as exc:
                failure = exc
        raise _RecordMayHaveArrivedError(failure)

    def _post(self, token: UnitToken, car: CAR) -> _RecordAnswered:
        return self._transport.answered(UPLOAD_RUNTIME_RECORD, token.token, body=car)

    def _token(self, unit: str) -> UnitToken:
        """A token of ``unit``. A token that cannot be had for now is asked for again until the deadline."""
        while True:
            try:
                return self._tokens.token(unit)
            except (UnavailableError, RetryLaterError) as exc:
                self._try_later(exc)
            except IntegrityError as exc:
                raise _TokenIntegrityError(exc.message) from None

    def _write(self, unit: str, token: UnitToken) -> tuple[CAR, bytes]:
        """Write the unit's record with the token's time, and read back the bytes to send."""
        try:
            self._written[unit] = self._check.write(UnitTerms(unit, run_terms_of(self._run, token)))
        except IntegrityError as exc:
            raise _TokenIntegrityError(exc.message) from None
        path = OutLayout(self._out_dir, unit).car_file
        car, _ = read_record(path)
        record = canonical_bytes(car.model_dump(mode="json", by_alias=True))
        if record != read_capped(path, MAX_MEMBER_BYTES):
            raise IntegrityError(f"{path}: The bytes of this file are not the standard form of the record in it.")
        run_id = self._run.first_unit_token.answer.run_id
        if car.run.id != run_id:
            raise IntegrityError(f"{path}: The record is of run {car.run.id}, not of this job's run {run_id}.")
        if car.unit != unit:
            raise IntegrityError(f"{path}: The record is of unit {car.unit}, not of the unit {unit}.")
        return car, record

    def _send_file(self, unit: str, file: RecordFile) -> None:
        content = read_file(self._out_dir, file)
        query = RuntimeFileQuery(kind=file.kind, unit=unit, name=file.name)
        while True:
            token = self._token(unit).token
            try:
                answered = self._transport.exchange(UPLOAD_RUNTIME_FILE, token, query=query, file=content)
                break
            except UnavailableError as exc:
                # The server takes a file it already holds again, so an unknown outcome is safe to repeat.
                self._try_later(exc)
        check_receipt(answered.answer, content)
        self._deadline.restart()

    def _try_later(self, failure: NotStoredError) -> None:
        """Wait before trying again, as long as the deadline allows."""
        try:
            self._deadline.sleep(wait_after(failure))
        except DeadlinePassedError as exc:
            raise DeadlinePassedError(exc.ended, failure.message) from None


def _may_have_arrived(failure: IlteroError) -> bool:
    """Whether the record may be at the server, after ``failure`` to send it."""
    unsure = isinstance(failure, OutcomeUnknownError | UnreadableAnswerError)
    return unsure or failure.an_earlier_attempt_may_have_arrived


def _is_of_one_unit(failure: IlteroError) -> bool:
    """Whether ``failure`` says something of one unit only, so the other units are still sent."""
    if isinstance(failure, _TokenIntegrityError):
        return False
    # A local file that could not be written. The server's refusals are a subclass of the same error.
    local_write = isinstance(failure, RecordNotSavedError) and not isinstance(failure, NotStoredError)
    return local_write or isinstance(failure, _OF_ONE_UNIT)


def _write_the_rest(
    run: RuntimeRun, check: PreparedRuntimeCheck, written: dict[str, AssureOutcome], waiting: WaitingRecords
) -> None:
    """Write the records of the units that have none, with the first token's terms. They were not sent."""
    for unit in check.units:
        try:
            written[unit] = check.write(UnitTerms(unit, run_terms_of(run, run.first_unit_token)))
        except IlteroError as exc:
            _also_failed(waiting, unit, exc.message, exc.code)
        except OSError as exc:
            _also_failed(waiting, unit, file_failure(exc), ExitCode.RECORD_NOT_SAVED)


def _also_failed(waiting: WaitingRecords, unit: str, why: str, code: ExitCode) -> None:
    before = waiting.results[unit]
    waiting.results[unit] = _not_sent(unit, f"{before.sentence} {why}", highest([before.exit_code, code]))


def _not_sent(unit: str, sentence: str, code: ExitCode = ExitCode.RECORD_NOT_SAVED) -> UnitUpload:
    return UnitUpload(unit, UnitStatus.NOT_SENT, None, sentence, code)


def _ranked(unit: UnitUpload) -> UnitUpload:
    """``unit`` with the code of a record not saved, when its record was not sent or has no answer. Another unit's
    code must not hide that."""
    if unit.status not in (UnitStatus.NOT_SENT, UnitStatus.NO_ANSWER):
        return unit
    return replace(unit, exit_code=highest([unit.exit_code, ExitCode.RECORD_NOT_SAVED]))


def _advice(units: tuple[UnitUpload, ...]) -> str | None:
    waiting = [unit for unit in units if unit.may_still_be_accepted]
    if not waiting:
        return None
    named = [unit.submission_id or f"the upload of unit {unit.unit}" for unit in waiting]
    return "\n".join(
        [
            "Do not close the run yet: a record the server has not checked when the run closes is not accepted.",
            "The server may still accept these record uploads, for which the CLI has no answer it can rely on:",
            *listed_lines(named),
        ]
    )
