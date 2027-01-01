"""The name a record gives a file it was handed: the file's name alone, never the directories above it.

A path can show how the runner's disk is laid out, so a record keeps only the
last part of it. The shared contract limits what that name may hold, so a
name it would refuse is refused here first, with a message that says which
file to rename.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from iltero_schemas.models.common.fields import FileName
from pydantic import TypeAdapter, ValidationError

from iltero.core.exceptions import UsageError

_FILE_NAME = TypeAdapter(FileName)
# How pydantic opens the message of a rule the contract raised; the rule's own words follow it.
_VALUE_ERROR = "Value error, "


def recorded_file_name(path: Path, label: str, *, named: str | None = None) -> str:
    """The name the record gives the file at ``path``. ``label`` says which file it is, for the message. ``named``
    is what the message calls the file in place of the label and its path."""
    try:
        return _FILE_NAME.validate_python(path.name)
    except ValidationError as exc:
        problem = exc.errors(include_url=False, include_input=False)[0]["msg"].removeprefix(_VALUE_ERROR)
        raise UsageError(
            f"{named or f'{label} {path}'}: A record cannot name this file ({problem}). Rename the file."
        ) from None


def check_file_names(files: Mapping[str, Path | None]) -> None:
    """Refuse, before any work, a given file whose name a record cannot hold. ``files`` maps each label to its path."""
    for label, path in files.items():
        if path is not None:
            recorded_file_name(path, label)
