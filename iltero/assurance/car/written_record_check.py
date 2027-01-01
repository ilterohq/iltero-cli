"""The check of a record before it is written: the checks ``record verify`` makes of the files a record keeps.

A stage that has kept its files and built its record asks this check to read the record back, as ``record verify``
will. It finds what a reader would find: a kept file that is not what the record says, a count that differs from the
files, a scan that reads another way. The stage then writes no record.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Final

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.car import CAR

from iltero.assurance.bundle.signing_keys import SigningKeysSource, record_keys
from iltero.assurance.car.build import checked_record
from iltero.assurance.car.kept_files import kept_problems, record_kept_files
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.not_given import with_key_words
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import EvaluatorError, InvalidInputError

# How many problems the message names. The rest are counted.
_PROBLEMS_NAMED: Final = 3


class RecordCheckError(EvaluatorError):
    """A record that does not pass the check of its files. ``problems`` is how many were found, or ``None`` when a file
    the record keeps could not be read back."""

    def __init__(self, message: str, *, problems: int | None) -> None:
        super().__init__(message)
        self.problems = problems


def check_written_record(
    document: dict[str, Any], *, out_dir: Path, car_file: Path, signing_keys_source: SigningKeysSource
) -> None:
    """Raise ``EvaluatorError`` (exit 4) unless ``document``, the record about to be written to ``car_file``, passes the
    checks of the files it keeps, which sit under ``out_dir``. ``signing_keys_source`` gives the keys a served bundle is
    checked against."""
    checked = checked_record(document, car_file)
    car = CAR.model_validate(checked)
    record = Record(car, checked, canonical_bytes(checked), out_dir, car_file, None, None)
    keys = record_keys(car, signing_keys_source)
    try:
        problems = with_key_words(kept_problems(record, record_kept_files(record), keys), car, signing_keys_source)
    except InvalidInputError as exc:
        raise RecordCheckError(
            f"{car_file}: The CLI cannot read back a file the record keeps, so it wrote no record. "
            f"{str(exc).rstrip('.')}.",
            problems=None,
        ) from None
    if problems:
        named = " ".join(f"{str(problem).rstrip('.')}." for problem in problems[:_PROBLEMS_NAMED])
        more = len(problems) - _PROBLEMS_NAMED
        rest = f" The CLI does not list {plural(more, 'other problem', 'other problems')}." if more > 0 else ""
        raise RecordCheckError(
            f"{car_file}: The record would not pass the checks of its files, so the CLI wrote no record. {named}{rest}",
            problems=len(problems),
        )
