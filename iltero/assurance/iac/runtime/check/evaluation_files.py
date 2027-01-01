"""The files that hold the evaluations of a runtime check, written beside its record.

A runtime check can name a very large number of evaluations. The record does not list them
as events. It keeps them in numbered files, a row for each check and the first evaluations that did not pass. This
module cuts the evaluations into files with the contract's own writer, writes each file in the stage's folder, and
returns the record's register line for each.

The writer gives one file at a time and holds none of them, so the evaluations are given to it in three passes. The
first pass is the writer's own, when it is made. The second pass measures every file (its size and a digest of its
bytes) and refuses the check, before the stage writes anything, if the files together are too large or the writer
refuses them. The third pass writes each file, and first checks that it is the file the second pass measured.
Nothing is ever deleted.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Any

from iltero_schemas.canonical import CANONICALIZATION
from iltero_schemas.models.common.event import AssuranceEvent, Executor
from iltero_schemas.models.common.numbered_files import NumberedFilesLimitError
from iltero_schemas.models.iac.runtime_evaluation_files import MAX_CITED_FILES_BYTES, evaluation_file_ref_id
from iltero_schemas.models.iac.runtime_evaluation_writing import EvaluationFileWriter, RecordFacts
from pydantic import ValidationError

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.car.record_package import MAX_GIVEN_BYTES
from iltero.assurance.events.check import checked_event
from iltero.assurance.run.stage import JSON_MEDIA_TYPE, StageFiles
from iltero.core.exceptions import EvaluatorError, InvalidInputError, contract_problems
from iltero.core.fs import atomic_write_private, ensure_output_dir

# The folder of the stage's evaluation files, inside the stage's own folder.
EVALUATIONS_FOLDER = "evaluations"
# The most bytes all the files a record cites may hold together: what ``record verify`` reads, less room for the record
# itself, and what the contract allows a runtime record.
MAX_KEPT_BYTES = min(MAX_GIVEN_BYTES, MAX_CITED_FILES_BYTES)
# What the user does when a record would be too large, in a run whose assertions the project chose.
CHECK_FEWER = "Check fewer assertions."
# What is said when the cited files together would pass that limit.
_TOO_LARGE = (
    "The files the record would cite hold more than {limit} bytes, and a record may cite at most {limit} bytes. "
    "{next_step}"
)


def facts_of(
    *,
    run_id: str,
    unit: str,
    reading_digest: str,
    executor: Executor,
    observed_at: str,
    source_commit: str,
    identities_digests: list[str],
) -> RecordFacts:
    """What the record says once, and every evaluation must agree with. ``identities_digests`` are the digests of the
    applied identities documents the run was served. A local run is served none."""
    return RecordFacts(
        run=run_id,
        unit=unit,
        reading_digest=reading_digest,
        executor=executor,
        observed_at=observed_at,
        source_commit=source_commit,
        identities_digests=sorted(identities_digests),
    )


def _order_of(event: dict[str, Any]) -> tuple[str, str]:
    """Where the contract's writer expects an evaluation: its assertion, then its subject's key (none comes first)."""
    subject = event.get("subject")
    key = subject.get("key") if isinstance(subject, dict) else None
    return event["assertion"]["id"], key or ""


def evaluations_in_file_order(events: list[dict[str, Any]]) -> Callable[[], Iterator[AssuranceEvent]]:
    """A function that gives the evaluations from the start each time it is called, in the order of the files.

    The order is worked out once from the documents. Each call builds the events one at a time, so a pass that stops
    early builds no more than it read.
    """
    order = sorted(range(len(events)), key=lambda index: _order_of(events[index]))

    def evaluations() -> Iterator[AssuranceEvent]:
        for index in order:
            yield checked_event(events[index])

    return evaluations


@contextmanager
def _contract_refusals() -> Iterator[None]:
    """Say what the contract's writer refuses in the CLI's terms.

    Passing a limit of the files, or holding more checks than a record may have a row for, is invalid input. Any other
    refusal is a defect of this build. The limit comes first, because a limit error is also a ``ValueError``.
    """
    try:
        yield
    except NumberedFilesLimitError as refused:
        raise InvalidInputError(
            f"The CLI cannot keep the evaluations of the check in files: {str(refused).rstrip('.')}."
        ) from None
    except ValidationError as refused:
        if all(error["loc"][:1] == ("checks",) and error["type"] == "too_long" for error in refused.errors()):
            raise InvalidInputError("The check has more assertions than a record may hold a row for.") from None
        raise EvaluatorError(
            f"The evaluations of the check do not meet the contract: {contract_problems(refused).rstrip('.')}."
        ) from None
    except ValueError as refused:
        raise EvaluatorError(
            f"The evaluations of the check do not meet the contract: {str(refused).rstrip('.')}."
        ) from None


def writer_of(events: list[dict[str, Any]], facts: RecordFacts) -> EvaluationFileWriter:
    """The contract's writer of the evaluations ``events``. Nothing is written.

    The writer makes its own pass over the evaluations here, so one that disagrees with the record's facts is refused
    now. An ``InvalidInputError`` says the evaluations pass a limit. Any other refusal is an ``EvaluatorError``.
    """
    with _contract_refusals():
        return EvaluationFileWriter(evaluations_in_file_order(events), facts)


@dataclass(frozen=True)
class MeasuredFiles:
    """What the measuring pass learned of the files: the size and the digest of each one, in order."""

    sizes: list[int]
    digests: list[str]

    @property
    def total_bytes(self) -> int:
        return sum(self.sizes)


def measure_evaluation_files(writer: EvaluationFileWriter, next_step: str = CHECK_FEWER) -> MeasuredFiles:
    """Go through every file the writer gives, keeping only each one's size and digest.

    The pass stops, and the check is refused, as soon as the files alone pass the most a record may cite. When it
    reaches the end, the contract has also checked the order, the limits of the files and the number of checks, and has
    proved that the evaluations are the same each time they are given.
    """
    sizes: list[int] = []
    digests: list[str] = []
    total = 0
    with _contract_refusals():
        for data in writer.files():
            total += len(data)
            if total > MAX_KEPT_BYTES:
                raise InvalidInputError(_TOO_LARGE.format(limit=MAX_KEPT_BYTES, next_step=next_step))
            sizes.append(len(data))
            digests.append(hashlib.sha256(data).hexdigest())
    return MeasuredFiles(sizes, digests)


def refuse_files_too_large(others: list[EvidenceEntry], measured: MeasuredFiles, next_step: str = CHECK_FEWER) -> None:
    """Refuse a record whose cited files would hold more than ``record verify`` reads, before any evaluation file is
    written. ``others`` are the register lines of the other files, counted each time they appear."""
    if sum(entry.size_bytes for entry in others) + measured.total_bytes > MAX_KEPT_BYTES:
        raise InvalidInputError(_TOO_LARGE.format(limit=MAX_KEPT_BYTES, next_step=next_step))


def _same_as_measured(measured: MeasuredFiles, number: int, data: bytes) -> None:
    """Refuse a file that is not the one the measuring pass saw. That means the writer did not give the same files in
    both passes, which is a defect of this build, and it is found before the file is written."""
    if number > len(measured.sizes):
        raise EvaluatorError("The evaluation files were not the same in both passes: the writer gave one more file.")
    if len(data) != measured.sizes[number - 1] or hashlib.sha256(data).hexdigest() != measured.digests[number - 1]:
        raise EvaluatorError(
            f"The evaluation files were not the same in both passes: file {number} differs from the one measured."
        )


def write_evaluation_files(
    files: StageFiles, writer: EvaluationFileWriter, measured: MeasuredFiles
) -> list[EvidenceEntry]:
    """Write each file of evaluations in the stage's folder, numbered from 1, and return its register line.

    Each file is compared with what the measuring pass saw before it is written, and only the file in hand is held.
    """
    directory = ensure_output_dir(files.layout.stage_dir(files.stage) / EVALUATIONS_FOLDER)
    entries: list[EvidenceEntry] = []
    with _contract_refusals():
        for number, data in enumerate(writer.files(), 1):
            _same_as_measured(measured, number, data)
            path = directory / f"{number:03d}.json"
            atomic_write_private(path, data, durable=True)
            entry = files.own_entry(path, JSON_MEDIA_TYPE)
            entries.append(replace(entry, ref_id=evaluation_file_ref_id(number), canonicalization=CANONICALIZATION))
    if len(entries) != len(measured.sizes):
        raise EvaluatorError("The evaluation files were not the same in both passes: the writer gave fewer files.")
    return entries
