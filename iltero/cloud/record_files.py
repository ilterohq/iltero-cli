"""The files a stage sends with its record, and what the server says it did with each.

A stage that read scanner reports owes the server the files it read them with. The plan stage of an image build owes
the image's index and the files of its vulnerability scans. The record and those files go in one multipart body. The
CLI reads each file from the stage's folder and checks it against the record's own list of files before it sends it. A
file that is larger than the server accepts is left out, and the upload says so at its end.

The server answers with one entry for each file the record lists, in the record's order. The CLI checks that every
entry is for the file it expects and that the server received what the CLI sent. For an image index, the server
also says whether it matches the record.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.common.sent_documents import (
    MAX_JSON_DEPTH,
    RECORD_LIMITS,
    SentDocumentError,
    within_json_shape,
)
from iltero_schemas.models.image.naming import IMAGE_INDEX

from iltero.assurance.car.record_package import read_member_up_to
from iltero.cloud.models.ingest import RecordSubmissionOutcome
from iltero.cloud.multipart import MultipartBody, build_multipart
from iltero.cloud.sent_files import sent_files
from iltero.core.exceptions import IlteroError, IntegrityError, InvalidInputError
from iltero.core.exit_codes import highest

# The name of the part that holds the record.
RECORD_PART: Final = "record"
# Where a message starts when it says what the server answered about the files.
_WHILE: Final = "While sending the record with its files, the server"
_MEBIBYTE: Final = 1024 * 1024
# What the server says when it did not accept a file the CLI sent. ``{file}`` is the file as a message names it.
_PROBLEM: Final = {
    "over_limit": "says {file} is over its size limit, although the CLI found it within that limit.",
    "not_carried": "says it did not receive {file}, which the CLI sent.",
    "not_the_named_file": "says {file} is not the file the record names.",
    "not_a_document_of_its_kind": "says it cannot read {file} as the kind of file the record says it is.",
    "holds_redacted_value": "found a value in {file} that the redaction policy should have hidden.",
}
# What the server says of an image index that does not match the record.
_INDEX_PROBLEM: Final = {
    "index_differs_from_record": "says the image index is not the index of the image the record names",
    "not_an_image_index": "says the image index is not one it can read",
    "platform_digests_differ_from_record": "says the image index lists other platform images than the record names",
    "holds_redacted_value": "found a value in the image index that the redaction policy should have hidden",
}


@dataclass(frozen=True)
class ListedFile:
    """A file the record lists for its stage, with whether the CLI sends it or leaves it out for its size."""

    document: DocumentName
    ref: EvidenceRef
    sent: bool

    @property
    def words(self) -> str:
        """The file as a message names it: by its path under ``--out``."""
        return f"the {self.document.replace('_', ' ')} {self.ref.path}"


def listed_files(car: CAR, stage: Stage) -> tuple[ListedFile, ...]:
    """The files ``stage`` sends with its record, in the order the record lists them. Empty for a stage that sends
    none. A file larger than the server accepts is listed too, and is not sent."""
    files = sent_files(car.change.activity)
    documents = files.listed(car, stage)
    if not documents:
        return ()
    within_limits, _ = files.within_limits(car, stage)
    return tuple(ListedFile(name, ref, ref.ref_id in within_limits) for name, ref in documents)


def check_record_size(record: bytes) -> None:
    """Refuse a record the server would refuse for its size or the values it holds, before it is sent."""
    if len(record) > RECORD_LIMITS.max_bytes or not within_json_shape(record, RECORD_LIMITS.max_values):
        raise InvalidInputError(
            "The record is too large to send. The server accepts a record of at most "
            f"{RECORD_LIMITS.max_bytes // _MEBIBYTE} MiB and {RECORD_LIMITS.max_values:,} values, nested at most "
            f"{MAX_JSON_DEPTH} levels deep. Nothing was sent."
        )


def _kept_file(out_dir: Path, car: CAR, stage: Stage, file: ListedFile) -> bytes:
    """The bytes of a file to send, once they are exactly the register's entry, and a document of its kind within the
    limits of that kind. One byte past the register's size is read, so a file that grew is seen as
    changed without holding the rest of it."""
    ref = file.ref
    content = read_member_up_to(out_dir, ref.path, ref.size_bytes + 1)
    if len(content) != ref.size_bytes or digest(content) != ref.digest:
        raise IntegrityError(
            f"The file {ref.path} is not the one the record names. Its bytes changed after the stage wrote the record."
        )
    try:
        sent_files(car.change.activity).read(car, stage, ref, content)
    except SentDocumentError as exc:
        if exc.reason == "over_its_limits":
            raise InvalidInputError(
                f"The file {ref.path} is too large for the server to accept: {exc}. Nothing was sent."
            ) from None
        raise IntegrityError(f"The file {ref.path} cannot be sent: {exc}.") from None
    return content


def record_with_files(
    car: CAR, stage: Stage, record: bytes, files: Sequence[ListedFile], out_dir: Path
) -> MultipartBody:
    """The multipart body of ``record``, the canonical bytes of ``car``, then each file the CLI sends for ``stage``, in
    the record's order."""
    parts = [(RECORD_PART, record)]
    parts += [(file.ref.ref_id, _kept_file(out_dir, car, stage, file)) for file in files if file.sent]
    return build_multipart(parts, sent_files(car.change.activity).request)


def check_file_answers(
    answer: RecordSubmissionOutcome, record: bytes, files: Sequence[ListedFile]
) -> list[IlteroError]:
    """What is wrong with the server's answer about the files. Nothing is wrong when the list is empty.

    A record the server could not read has no entries. Otherwise there is one entry for each listed file, in order.
    """
    problems: list[IlteroError] = []
    if answer.record_part_digest != digest(record):
        problems.append(IntegrityError(f"{_WHILE} named a different digest for the record from the one the CLI sent."))
    if answer.results[0].outcome == "invalid":
        if answer.files or answer.image_index_outcome is not None:
            problems.append(IntegrityError(f"{_WHILE} answered for files of a record it could not read."))
        return problems
    if [(entry.ref_id, entry.document) for entry in answer.files] != [(f.ref.ref_id, f.document) for f in files]:
        problems.append(
            IntegrityError(f"{_WHILE}'s answer did not name each file the record lists once, in the record's order.")
        )
        return problems
    for entry, file in zip(answer.files, files, strict=True):
        if not file.sent:
            if entry.outcome != "over_limit":
                problems.append(
                    IntegrityError(
                        f"{_WHILE} answered for {file.words} as if it was sent. "
                        "The CLI left it out because it is too large."
                    )
                )
        elif entry.outcome != "accepted":
            problems.append(IntegrityError(f"{_WHILE} {_PROBLEM[entry.outcome].format(file=file.words)}"))
        elif entry.part_digest != file.ref.digest:
            problems.append(
                IntegrityError(
                    f"{_WHILE} says it received bytes of {file.words} that differ from the bytes the CLI sent."
                )
            )
    return problems + _index_problems(answer, files)


def _index_problems(answer: RecordSubmissionOutcome, files: Sequence[ListedFile]) -> list[IlteroError]:
    """What is wrong with the server's answer about the image index, for files that are the ones listed."""
    outcome = answer.image_index_outcome
    sent = [
        entry for entry, file in zip(answer.files, files, strict=True) if file.document == IMAGE_INDEX and file.sent
    ]
    if not sent:
        return (
            [] if outcome is None else [IntegrityError(f"{_WHILE} answered for an image index the CLI did not send.")]
        )
    if outcome is None:
        # The answer may leave this out for a refused record, or for a file that was not accepted.
        if answer.results[0].outcome == "rejected" or sent[0].outcome != "accepted":
            return []
        return [IntegrityError(f"{_WHILE} did not say whether the image index matches the record.")]
    # What the file's own entry already says is not said twice. Only another list of platform images is news then.
    said = sent[0].outcome != "accepted" and outcome != "platform_digests_differ_from_record"
    if outcome == "accepted" or said:
        return []
    return [IntegrityError(f"{_WHILE} {_INDEX_PROBLEM[outcome]} ({outcome}).")]


def strongest(problems: Sequence[IlteroError]) -> IlteroError:
    """The problem that decides the exit code under the CLI's precedence, with the messages of those of its code."""
    code = highest(problem.code for problem in problems)
    same = [problem for problem in problems if problem.code == code]
    return same[0] if len(same) == 1 else IlteroError(" ".join(problem.message for problem in same), code)
