"""What became of each unit of a runtime check, and the rules an answer of the server must meet to be believed.

An answer that does not fit what the CLI sent is an integrity failure. The words of a message never repeat anything
the server sent except an id and a reason from a fixed list.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

from iltero_schemas.canonical.common.encoding import digest

from iltero.assurance.run.stage import AssureOutcome
from iltero.cloud.iac.runtime_models import (
    RuntimeFileReceipt,
    RuntimeRecordAnswer,
    RuntimeRecordPending,
    RuntimeSubmissionOutcome,
)
from iltero.cloud.refusals import (
    INTEGRITY_REFUSALS,
    NOT_STORED_REFUSALS,
    RUNTIME_INTEGRITY_REFUSALS,
    RUNTIME_NOT_STORED_REFUSALS,
)
from iltero.core.exceptions import IntegrityError
from iltero.core.exit_codes import ExitCode

_MISMATCH: Final = "The server's answer does not fit what the CLI sent:"
_OTHER_UPLOAD: Final = f"{_MISMATCH} the result in the answer is for a different upload."
_SCAN_AGAIN: Final = "Re-run all jobs, including the scan job, so that the scanner reads the resources again."
_NOT_CHECKED: Final[Mapping[str, str]] = {
    "check_did_not_finish": "The server's check of the record did not finish.",
    "run_ended_before_check": "The run ended before the server checked the record.",
}
_KEPT: Final = frozenset({"accepted", "duplicate"})
_ALSO_SENT_ANOTHER: Final = (
    "The server accepted the record. This attempt also sent the server a different record of the unit. Find out what "
    "sent it before you rely on the records of this run."
)
_CONFLICT: Final = (
    "The server already holds a different record for this unit from this run. Re-run all jobs, including the scan job."
)


class UnitStatus(StrEnum):
    """What became of one unit's record."""

    ACCEPTED = "accepted"
    REFUSED = "refused"
    NOT_CHECKED = "not_checked"
    # The record may have reached the server and the CLI has no answer to it that it can rely on.
    NO_ANSWER = "no_answer"
    # The record never left, or the server's status shows that it did not take it.
    NOT_SENT = "not_sent"


@dataclass(frozen=True)
class UnitUpload:
    """What became of one unit, in words for a user."""

    unit: str
    status: UnitStatus
    # The server's id of the record upload. ``None`` when the server gave none.
    submission_id: str | None
    sentence: str
    exit_code: ExitCode
    # Whether the server may still accept a record that has no answer.
    may_still_be_accepted: bool = False


@dataclass(frozen=True)
class RuntimeUpload:
    """What the upload of a runtime check did."""

    # One entry for each unit, in the order of the prepared check.
    units: tuple[UnitUpload, ...]
    # The code of the upload only. A check that failed is not in it.
    exit_code: ExitCode
    # What to do about records that the server may still accept. ``None`` when there is none.
    advice: str | None
    # Warnings about the CI job, from the answers that gave the run tokens.
    warnings: tuple[str, ...]
    # What writing each unit's record gave. It names resources, so it is not printed here.
    written: Mapping[str, AssureOutcome] = field(repr=False)


def check_receipt(receipt: RuntimeFileReceipt, content: bytes) -> None:
    """Raise unless ``receipt`` is about exactly the bytes sent."""
    if receipt.body_digest != digest(content) or receipt.size != len(content):
        raise IntegrityError(f"{_MISMATCH} the receipt of a file names a different digest or size.")


def check_pending(pending: RuntimeRecordPending, record_digest: str, submission_id: str | None) -> None:
    """Raise unless ``pending`` is about the record sent, under the id an earlier answer gave."""
    if pending.body_digest != record_digest:
        raise IntegrityError(f"{_MISMATCH} the answer names a different record.")
    _check_id(pending.submission_id, submission_id)


def result_of_answer(
    unit: str, answer: RuntimeRecordAnswer, record_digest: str, submission_id: str | None
) -> UnitUpload:
    """What the server's final answer says of ``unit``'s record, once it fits what was sent.

    ``record_digest`` is the digest of the record's bytes, which are the canonical form of the record.
    """
    _check_id(answer.submission_id, submission_id)
    found = answer.submission_id
    if answer.status == "not_checked":
        if answer.outcome is not None or answer.not_checked_reason is None:
            raise IntegrityError(
                f"{_MISMATCH} the answer says the record was not checked, but it also gives a result or gives no "
                "reason."
            )
        why = _NOT_CHECKED[answer.not_checked_reason]
        return UnitUpload(unit, UnitStatus.NOT_CHECKED, found, f"{why} {_SCAN_AGAIN}", ExitCode.RECORD_NOT_SAVED)
    outcome = answer.outcome
    if outcome is None or answer.not_checked_reason is not None:
        raise IntegrityError(
            f"{_MISMATCH} the answer says the record was checked, but it gives no result, or gives a reason for not "
            "checking it."
        )
    _check_outcome(outcome, found, record_digest)
    result = outcome.results[0]
    if (answer.status == "accepted") != (result.outcome in _KEPT):
        raise IntegrityError(f"{_MISMATCH} the answer's status and its result disagree.")
    if answer.status == "accepted":
        if result.different_content_kept_in_this_attempt:
            return UnitUpload(unit, UnitStatus.ACCEPTED, found, _ALSO_SENT_ANOTHER, ExitCode.RECORD_NOT_SAVED)
        return UnitUpload(unit, UnitStatus.ACCEPTED, found, "The server accepted the record.", ExitCode.OK)
    code, sentence = _refusal(result.outcome, result.reason)
    return UnitUpload(unit, UnitStatus.REFUSED, found, sentence, code)


def _check_id(found: str, expected: str | None) -> None:
    if expected is not None and found != expected:
        raise IntegrityError(f"{_MISMATCH} the answer names a different upload.")


def _check_outcome(outcome: RuntimeSubmissionOutcome, submission_id: str, record_digest: str) -> None:
    if outcome.submission_id != submission_id or outcome.body_digest != record_digest:
        raise IntegrityError(_OTHER_UPLOAD)
    if outcome.results[0].event_digest not in (None, record_digest):
        raise IntegrityError(f"{_MISMATCH} the result in the answer is for a different record.")


def _refusal(outcome: str, reason: str | None) -> tuple[ExitCode, str]:
    """The exit code and the words for a record the server did not take."""
    if outcome == "conflict":
        return ExitCode.RECORD_NOT_SAVED, _CONFLICT
    if outcome == "invalid":
        return (
            ExitCode.EVALUATOR_ERROR,
            "The server rejected the record as not valid. Report it to whoever runs the server.",
        )
    said = reason or ""
    refused = f"The server refused the record ({said})."
    why = (INTEGRITY_REFUSALS | RUNTIME_INTEGRITY_REFUSALS).get(said)
    if why is not None:
        return ExitCode.INTEGRITY_FAILED, f"{refused} {why}"
    why, todo = (NOT_STORED_REFUSALS | RUNTIME_NOT_STORED_REFUSALS).get(said, ("", ""))
    return ExitCode.RECORD_NOT_SAVED, " ".join(part for part in (refused, why, todo) if part)
