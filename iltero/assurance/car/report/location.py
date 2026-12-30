"""Where a record's unit keeps its code, as a path in the repository.

A code-scanning service shows each finding at a file or a folder of the
repository. A finding names a resource, not a line of code. The record's
IaC tool searches the unit's code for the line that declares the resource,
and the SARIF report points the finding there. A resource it cannot place
is shown at the folder that holds the unit's code.

The record does not say where that folder is. The project's configuration
does: a project without a units file keeps its one unit's code at its own
root, and the units file names each unit's folder. The project's units file
must be the one the record names, by digest. Otherwise the folders may have
moved since the record was written.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from iltero_schemas.models.common.car import CAR

from iltero.assurance.iac.tool import IacTool
from iltero.config.load import CONFIG_DIR, LoadedConfig, repository_root
from iltero.config.units import UNITS_FILE, project_units
from iltero.core.exceptions import UsageError


@dataclass(frozen=True)
class UnitLocation:
    """A unit's name, and the folder that holds its code as a URI relative to the repository root.

    ``folder`` and ``repository`` are the same folder and the repository's root on this machine.
    """

    unit: str
    uri: str
    folder: Path
    repository: Path


@dataclass(frozen=True)
class CodeLine:
    """The line that declares a resource: its file as a URI relative to the repository root, and its number."""

    uri: str
    line: int


def _uri(path: Path) -> str:
    return quote(path.as_posix(), safe="/")


def unit_location(config: LoadedConfig | None, car: CAR) -> UnitLocation:
    """Where the record's unit keeps its code, from the project the command runs in."""
    if config is None:
        raise UsageError(
            "A SARIF report points at the unit's code, and only the project's configuration says where it is. "
            "Run the command inside the project the record belongs to, or name its configuration with --config."
        )
    project = project_units(config)
    recorded = None if car.units_file is None else car.units_file.digest
    if project.digest != recorded:
        raise UsageError(
            f"This project's {CONFIG_DIR}/{UNITS_FILE} is not the one the record names, "
            "so the unit's code may no longer be where it was when the record was written."
        )
    folder = config.root
    if project.digest is not None:
        unit = next((unit for unit in project.units if unit.name == car.unit), None)
        if unit is None:
            raise UsageError(f"This project's {CONFIG_DIR}/{UNITS_FILE} does not list the record's unit {car.unit!r}.")
        folder = config.root / unit.working_directory
    repository = repository_root(config.root)
    if repository is None:
        raise UsageError(f"A SARIF report names paths in a repository, and the project at {config.root} is in none.")
    here = config.root.resolve(strict=False).relative_to(repository).as_posix()
    if here != car.subject.project_directory:
        raise UsageError(
            f"The record is of the project in {car.subject.project_directory}, and this project is in {here}. A SARIF "
            "report points at the unit's code, so run the command inside the record's project, or name its "
            "configuration with --config."
        )
    resolved = folder.resolve(strict=False)
    return UnitLocation(car.unit, _uri(resolved.relative_to(repository)), resolved, repository)


def resource_lines(location: UnitLocation, tool: IacTool, subjects: Iterable[str]) -> dict[str, CodeLine]:
    """The line that declares each subject that ``tool`` can place in the unit's code."""
    found = tool.locate(location.folder, subjects, location.repository)
    return {subject: CodeLine(_uri(at.path.relative_to(location.repository)), at.line) for subject, at in found.items()}
