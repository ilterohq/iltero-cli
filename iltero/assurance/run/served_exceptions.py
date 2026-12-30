"""The exceptions the server served a stage of a run it opened, kept as an exact copy beside the record.

The server fixes the exceptions when it opens the run. It serves them with the
run token of the one stage the run's activity applies them at, even when there
are none. That stage keeps an exact copy of what it was served, as canonical
JSON, so a reader can work out again which failures the exceptions cover. A
covered result stays ``fail`` in the record. Only the stage's count of the
failed checks an exception covers in full changes what the step does.

Each change type works out which of its failures the exceptions cover. This
module keeps the copy and names those failures in the record.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Final

from iltero_schemas.canonical import CANONICALIZATION, canonical_bytes
from iltero_schemas.models.common.served_exceptions import (
    ExceptedFailure,
    ServedExceptions,
    ServedExceptionsUsed,
    sorted_excepted_failures,
)

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.run.origin import ServedRun
from iltero.assurance.run.stage import JSON_MEDIA_TYPE, StageFiles
from iltero.core.exceptions import IntegrityError
from iltero.core.fs import atomic_write_private, ensure_output_dir

# The name the stage keeps its copy of the served exceptions under.
SERVED_EXCEPTIONS_FILE: Final = "served-exceptions.json"


@dataclass(frozen=True)
class AppliedServedExceptions:
    """The stage's copy of the served exceptions, as its register line, and what the record says of them."""

    entry: EvidenceEntry
    used: ServedExceptionsUsed

    @property
    def excepted_failures(self) -> list[ExceptedFailure]:
        return self.used.excepted_failures


def served_exceptions_of(served: ServedRun) -> ServedExceptions:
    """The exceptions the server served the stage. A server that opened the run always serves them at the stage that
    applies them, even when there are none, so an answer without them is refused rather than read as no exceptions."""
    if served.served_exceptions is None:
        raise IntegrityError("The server opened the run but sent this stage no exceptions document.")
    return served.served_exceptions


def served_environment_of(served: ServedRun) -> str:
    """The environment of the run a served exception must be for. A change run always has one."""
    if served.environment is None:
        raise IntegrityError("The server sent exceptions to a run that names no environment.")
    return served.environment.name


def keep_served_exceptions(
    files: StageFiles, served: ServedExceptions, failures: Iterable[ExceptedFailure]
) -> AppliedServedExceptions:
    """Keep a copy of ``served`` in the stage's folder, and name ``failures``, the failed results it covers."""
    data = canonical_bytes(served.model_dump(mode="json", by_alias=True))
    path = ensure_output_dir(files.layout.stage_dir(files.stage)) / SERVED_EXCEPTIONS_FILE
    atomic_write_private(path, data, durable=True)
    entry = replace(files.own_entry(path, JSON_MEDIA_TYPE), canonicalization=CANONICALIZATION)
    used = ServedExceptionsUsed(
        digest=entry.digest, copy_path=entry.path, excepted_failures=sorted_excepted_failures(list(failures))
    )
    return AppliedServedExceptions(entry, used)
