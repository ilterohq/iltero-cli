"""What a runtime check reads from the project, all of it before the server is asked for anything.

The commit, the project's folder and its redaction policy go into every unit's record. The units file says which unit
the run is opened for. A problem with any of them stops the command before it opens a run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.event import Executor
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.iac.runtime.check.record import refuse_a_folder_in_use
from iltero.assurance.run.attribution import executor_of, placement_of, project_tree_of, source_of
from iltero.assurance.run.layout import UNITS_DIR, OutLayout
from iltero.assurance.run.record import units_file_record
from iltero.assurance.run.request import served_policy
from iltero.config.load import LoadedConfig
from iltero.config.units import check_unit, project_units
from iltero.core.fs import ensure_output_dir


@dataclass(frozen=True)
class RuntimeProject:
    """What the check reads from the project."""

    # The units the project declares, in deploy order. A project without a units file has one.
    units: tuple[str, ...]
    # The unit the command asks for the run's first token with. It is one of the units the run covers.
    opening_unit: str
    # The units file as the run records it, or ``None``.
    units_file: dict[str, Any] | None
    policy: RedactionPolicy = field(repr=False)
    source: Source
    # The project's folder relative to the repository's root, and its git tree at the commit.
    project_directory: str
    project_tree: dict[str, str]
    executor: Executor


def read_runtime_project(config: LoadedConfig | None, *, scratch: Path, opening_unit: str | None) -> RuntimeProject:
    """Read the project ``config`` describes. ``scratch`` is a private folder for working files.

    ``opening_unit`` is the unit the user chose to open the run with, or ``None`` for the first unit the project
    declares. A unit the project's units file does not list is refused.
    """
    if opening_unit is not None:
        check_unit(config, opening_unit, named_by="--opening-unit")
    units = project_units(config)
    policy = served_policy(config)
    placement = placement_of(config.root if config is not None else Path.cwd())
    source = source_of(placement, scratch=scratch)
    return RuntimeProject(
        units=tuple(unit.name for unit in units.units),
        opening_unit=opening_unit or units.units[0].name,
        units_file=units_file_record(units),
        policy=policy,
        source=source,
        project_directory=placement.project_directory,
        project_tree=project_tree_of(placement, source.commit.sha, scratch=scratch),
        executor=executor_of(),
    )


def prepare_out_folder(out_dir: Path, units: tuple[str, ...]) -> None:
    """Make the units folder of ``--out``, and refuse a folder that already holds a run, or files an earlier check
    left for any unit. A folder that is a link, or cannot be written, is refused here, before the server is asked.

    The check refuses it again once it knows the units of the run. This first look covers the units the project
    declares and every unit folder already there, so most such folders are refused early.
    """
    found = ensure_output_dir(out_dir / UNITS_DIR)
    there = [each.name for each in found.iterdir() if each.is_dir()]
    for unit in sorted({*units, *there}):
        refuse_a_folder_in_use(OutLayout(out_dir, unit))
