"""A file of the project that a record names by its path in the project folder."""

from __future__ import annotations

from pathlib import Path
from typing import Final

from iltero_schemas.models.common.fields import ProjectPath
from pydantic import TypeAdapter, ValidationError

from iltero.core.exceptions import InvalidInputError, contract_problems

_PROJECT_PATH: Final[TypeAdapter[str]] = TypeAdapter(ProjectPath)


def project_file(path: Path, project: Path, what: str) -> tuple[Path, str]:
    """The file ``path`` resolves to, and its path in the folder ``project`` as a record names it.

    The path is resolved once, and the caller reads the resolved file, so no link can change between the check and
    the read. A file outside the project, or one whose path a record cannot hold, is an input error. ``what`` names
    the file in the message, such as "exceptions file".
    """
    resolved = path.resolve()
    try:
        relative = resolved.relative_to(project.resolve()).as_posix()
    except ValueError:
        relative = None
    if relative is None or relative == ".":
        raise InvalidInputError(
            f"{path}: The {what} is outside the project folder {project}. Put it in the project, so the record can "
            "name it by its path there."
        )
    try:
        return resolved, _PROJECT_PATH.validate_python(relative)
    except ValidationError as exc:
        raise InvalidInputError(
            f"{path}: A record cannot name the {what} by this path: {contract_problems(exc).rstrip('.')}. Rename it."
        ) from None
