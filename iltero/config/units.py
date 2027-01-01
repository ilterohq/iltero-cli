"""The project's units, from ``.iltero/units.json``, and the order to deploy them.

A unit is one piece of the stack that is planned and applied on its own.
A project with several units lists them in this file, next to its
``config.yml``. Each unit names the units it depends on and the directory
that holds its code. A project without the file has one unit, ``root``,
whose code is the project itself.

The file is read strictly. A key the CLI does not know, a key given twice,
a name that is not already lowercase, a dependency on a unit the file does
not list, a cycle, or a directory outside the project is an error that
names the file. The order puts every unit after the units it depends on.
Units that could go in either order are sorted by name, so the order is
the same every time.
"""

from __future__ import annotations

import hashlib
import heapq
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Annotated

from iltero_schemas.models.common.units_file import MAX_UNITS
from pydantic import AfterValidator, Field, ValidationError, model_validator

from iltero.config.load import CONFIG_DIR, CONFIG_FILE, LoadedConfig
from iltero.config.schema import RelativePath, StrictModel
from iltero.core.exceptions import IlteroError, UsageError, contract_problems
from iltero.core.fs import read_capped
from iltero.core.strict_json import DuplicateKeyError, strict_loads
from iltero.core.validation import DEFAULT_UNIT, RESOURCE_ID_PATTERN, WINDOWS_RESERVED_NAMES

UNITS_FILE = "units.json"
# The one version of the file this CLI reads.
UNITS_VERSION = 1
# A file of MAX_UNITS units is a few kilobytes; this is a generous ceiling.
MAX_UNITS_BYTES = 1024 * 1024
# Where the code of the one unit of a project without the file is: the project itself.
_PROJECT_DIRECTORY = "."


def _unit_name(value: str) -> str:
    if not RESOURCE_ID_PATTERN.fullmatch(value):
        raise ValueError("must be 1 to 64 letters, digits, underscores or hyphens, not starting with a hyphen")
    if value != value.lower():
        raise ValueError("must be lowercase")
    if value in WINDOWS_RESERVED_NAMES:
        raise ValueError("is a reserved device name on Windows")
    if value == DEFAULT_UNIT:
        raise ValueError(f"{DEFAULT_UNIT!r} is the unit of a project without {UNITS_FILE}, so choose another name")
    return value


UnitName = Annotated[str, AfterValidator(_unit_name)]


def _current_version(value: int) -> int:
    if value != UNITS_VERSION:
        raise ValueError(f"must be {UNITS_VERSION}")
    return value


@dataclass(frozen=True)
class Unit:
    """One unit: its name, the units it depends on, and its code's directory relative to the project."""

    name: str
    depends_on: tuple[str, ...]
    working_directory: str

    @property
    def directory(self) -> str:
        """The unit's directory as a record names it: relative to the project, with no "./" part, "." for its own."""
        return PurePosixPath(self.working_directory).as_posix()


class UnitEntry(StrictModel):
    name: UnitName
    depends_on: list[UnitName] = Field(max_length=MAX_UNITS)
    working_directory: RelativePath


def _in_cycles(waiting: dict[str, set[str]]) -> list[str]:
    """The units that cannot be ordered, less those that only depend on a cycle without being part of one."""
    left = {name: set(needs) for name, needs in waiting.items()}
    while True:
        needed = set().union(*left.values())
        dropped = [name for name in left if name not in needed]
        if not dropped:
            return sorted(left)
        for name in dropped:
            del left[name]


def _order(entries: list[UnitEntry]) -> list[UnitEntry]:
    """Every unit after the units it depends on, ties by name. Units that cannot be ordered form a cycle."""
    waiting = {entry.name: set(entry.depends_on) for entry in entries}
    by_name = {entry.name: entry for entry in entries}
    ready = [name for name, needs in waiting.items() if not needs]
    heapq.heapify(ready)
    ordered: list[UnitEntry] = []
    while ready:
        name = heapq.heappop(ready)
        ordered.append(by_name[name])
        del waiting[name]
        for other, needs in waiting.items():
            if name in needs:
                needs.remove(name)
                if not needs:
                    heapq.heappush(ready, other)
    if waiting:
        raise ValueError(f"units depend on each other in a cycle: {', '.join(_in_cycles(waiting))}")
    return ordered


class UnitsFile(StrictModel):
    version: Annotated[int, AfterValidator(_current_version)]
    units: list[UnitEntry] = Field(min_length=1, max_length=MAX_UNITS)

    @model_validator(mode="after")
    def _units_fit_together(self) -> UnitsFile:
        names = [entry.name for entry in self.units]
        repeated = sorted({name for name in names if names.count(name) > 1})
        if repeated:
            raise ValueError(f"units appear more than once: {', '.join(repeated)}")
        for entry in self.units:
            if len(set(entry.depends_on)) != len(entry.depends_on):
                raise ValueError(f"unit {entry.name}: names a dependency twice")
            if entry.name in entry.depends_on:
                raise ValueError(f"unit {entry.name}: depends on itself")
            unknown = sorted(set(entry.depends_on) - set(names))
            if unknown:
                raise ValueError(f"unit {entry.name}: depends on units the file does not list: {', '.join(unknown)}")
        _order(self.units)
        return self


def _parse(path: Path) -> tuple[UnitsFile, str]:
    """The file's units, and the digest of the bytes they were read from."""
    try:
        data = read_capped(path, MAX_UNITS_BYTES)
        raw = strict_loads(data)
    except IlteroError as exc:
        raise UsageError(exc.message) from exc
    except DuplicateKeyError as exc:
        raise UsageError(f"{path}: A key appears twice in one object.") from exc
    except json.JSONDecodeError as exc:
        raise UsageError(f"{path}: The file is not valid JSON (line {exc.lineno}, column {exc.colno}).") from exc
    except UnicodeDecodeError as exc:
        raise UsageError(f"{path}: The file is not UTF-8 text.") from exc
    except RecursionError as exc:
        raise UsageError(f"{path}: The JSON in the file is nested too deeply.") from exc
    except ValueError as exc:
        raise UsageError(f"{path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise UsageError(f"{path}: The top level of the file must be an object.")
    try:
        return UnitsFile.model_validate(raw), "sha256:" + hashlib.sha256(data).hexdigest()
    except ValidationError as exc:
        raise UsageError(f"{path}: {contract_problems(exc, show_document_keys=True)}") from exc


def _check_directories(root: Path, path: Path, entries: list[UnitEntry]) -> None:
    """Each unit's directory stays inside the project, exists, is a directory, is in no other project's folder, and
    is no other unit's.

    Two spellings of one directory are found by the file's identity. Some
    filesystems report no identity (an inode number of 0); there the
    resolved path stands in for it.
    """
    seen: dict[tuple[int, int] | Path, str] = {}
    for entry in entries:
        where = f"{path}: The working_directory {entry.working_directory} of unit {entry.name}"
        try:
            resolved = (root / entry.working_directory).resolve(strict=False)
        except (OSError, RuntimeError) as exc:  # a loop of links; Python before 3.13 raises RuntimeError
            raise UsageError(f"{where} cannot be resolved, because it is a loop of links.") from exc
        if not resolved.is_relative_to(root):
            raise UsageError(f"{where} leads outside the project through a link.")
        try:
            found = os.stat(resolved)
        except OSError as exc:
            raise UsageError(f"{where} does not exist.") from exc
        if not stat.S_ISDIR(found.st_mode):
            raise UsageError(f"{where} is not a folder.")
        inside = [resolved, *resolved.parents[: len(resolved.relative_to(root).parts) - 1]]
        if resolved != root and any((level / CONFIG_DIR / CONFIG_FILE).is_file() for level in inside):
            raise UsageError(f"{where} is in another project's folder, so its code is not this project's code.")
        key: tuple[int, int] | Path = (found.st_dev, found.st_ino) if found.st_ino else resolved
        if key in seen:
            raise UsageError(f"{where} is the same folder as that of unit {seen[key]}.")
        seen[key] = entry.name


def _units_path(config: LoadedConfig | None) -> Path | None:
    """Where the project's units file is, or ``None`` when there is no project or no file."""
    if config is None:
        return None
    path = config.root / CONFIG_DIR / UNITS_FILE
    return path if os.path.lexists(path) else None


@dataclass(frozen=True)
class ProjectUnits:
    """The project's units in deploy order, and the digest of the units file they came from, if any."""

    units: tuple[Unit, ...]
    digest: str | None


def project_units(config: LoadedConfig | None) -> ProjectUnits:
    """The project's units in deploy order: the units file's, or the one unit ``root`` when there is none."""
    path = _units_path(config)
    if config is None or path is None:
        return ProjectUnits((Unit(DEFAULT_UNIT, (), _PROJECT_DIRECTORY),), None)
    parsed, digest = _parse(path)
    entries = _order(parsed.units)
    _check_directories(config.root, path, entries)
    return ProjectUnits(tuple(Unit(e.name, tuple(e.depends_on), e.working_directory) for e in entries), digest)


def check_unit(config: LoadedConfig | None, unit: str, *, named_by: str = "--unit") -> None:
    """Refuse a unit the project's units file does not list; a project without the file takes any unit.
    ``named_by`` is the option the user named the unit with."""
    if _units_path(config) is None:
        return
    names = [listed.name for listed in project_units(config).units]
    if unit not in names:
        raise UsageError(
            f"{CONFIG_DIR}/{UNITS_FILE} lists this project's units, and {unit!r} is not one of them. "
            f"Pass {named_by} with one of: {', '.join(names)}."
        )
