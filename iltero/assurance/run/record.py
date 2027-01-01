"""What a run records about itself: the run, each unit, each stage.

``run.json`` names the run — its id and how it was derived, the stages
expected, and, per unit, the plan it was evaluated over and what each stage
produced for it. A run may cover several units written by separate
invocations into the same ``--out``, so the first invocation creates the
file and every later one reads it back and extends it.

What is read back is validated, not trusted: ``--out`` is an ordinary
directory that anything else in a pipeline can write to, so a file that is
not exactly a run record of this version is an input error, and a unit that
was already recorded over a different plan is refused rather than replaced.
A recorded code never goes down.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any, Literal

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.car import OutOfScope
from iltero_schemas.models.common.fields import Digest, EnforcementMode, Identifier, Timestamp
from iltero_schemas.models.common.fields import PlanDigest as PlanDigestField
from iltero_schemas.models.common.units_file import UnitsFile
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from iltero.assurance.adapters._io import load_json
from iltero.assurance.iac.readings import PlanDigest
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage_scope import StageScope, check_same_scope
from iltero.config.load import CONFIG_DIR
from iltero.config.units import UNITS_FILE, ProjectUnits
from iltero.core.exceptions import IntegrityError, InvalidInputError, contract_problems
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import atomic_write_private, ensure_output_dir

# The kinds of the run's own record, which every unit shares, and of each unit's record of its stages.
RUN_KIND = "RunRecord"
UNIT_KIND = "UnitRecord"
# Who opened a run: the server, or this CLI on its own. Offline a run's id is derived from what its first unit checked;
# only a run the server opened is issued one.
RunOpenedBy = Literal["server", "local"]
# A record is small; the cap only stops a wrong file from being read whole.
MAX_RECORD_BYTES = 4 * 1024 * 1024
UuidValue = Annotated[str, Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class RecordRun(_Strict):
    id: UuidValue
    opened_by: RunOpenedBy


class StageResult(_Strict):
    exit_code: int = Field(ge=int(ExitCode.OK), le=int(ExitCode.REPLAY_MISMATCH))
    enforcement_mode: EnforcementMode


class UnitResult(_Strict):
    # The digest of what the unit's record checked: its plan, by the run's plan digest rule, or its image.
    content_digest: PlanDigestField
    # The unit's change, fixed by its pre-deploy stage; ``None`` until then.
    change_digest: Digest | None
    stages: dict[Identifier, StageResult]


class RunRecord(_Strict):
    """``run.json`` as it is read back: every field required, nothing else accepted."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["RunRecord"]
    run: RecordRun
    environment: Identifier | None
    # The units file the project declared when the run started, as a record names it.
    units_file: UnitsFile | None
    units: dict[Identifier, UnitResult]
    expected_stages: list[Identifier]
    out_of_scope: list[OutOfScope]
    started_at: Timestamp
    exit_codes: dict[Identifier, int]
    # Every unit the run covers. Only a runtime check of a run the server opened writes it, from its first unit on, so a
    # run that stopped halfway shows which units are missing. Every other run file leaves the field out.
    units_due: list[Identifier] | None = None


def units_file_record(project: ProjectUnits) -> dict[str, Any] | None:
    """What a run records about the units file the project declares; ``None`` when it has none."""
    if project.digest is None:
        return None
    return {
        "path": f"{CONFIG_DIR}/{UNITS_FILE}",
        "digest": project.digest,
        # In deploy order, each unit with its directory and the units it depends on, sorted by name.
        "units": [
            {"name": unit.name, "directory": unit.directory, "depends_on": sorted(unit.depends_on)}
            for unit in project.units
        ],
    }


def _write(path: Path, document: dict[str, Any]) -> None:
    """Write a file a digest covers, in canonical JSON: its one exact form, on one line."""
    ensure_output_dir(path.parent)
    atomic_write_private(path, canonical_bytes(document), durable=True)


def _write_readable(path: Path, document: dict[str, Any]) -> None:
    """Write a file no digest covers, indented for a person to read, with its keys sorted and a final newline."""
    ensure_output_dir(path.parent)
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    atomic_write_private(path, text.encode("utf-8"), durable=True)


def _read(path: Path) -> dict[str, Any]:
    document = load_json(path, max_bytes=MAX_RECORD_BYTES, required_keys=("apiVersion",)).document
    try:
        RunRecord.model_validate(document)
    except ValidationError as exc:
        raise InvalidInputError(f"{path}: This is not a run record of this version: {contract_problems(exc)}") from None
    return document


def open_run(
    layout: OutLayout,
    *,
    run_identity: dict[str, str],
    content_digest: str,
    environment: str | None,
    started_at: str,
    stages: StageScope,
    units_file: dict[str, Any] | None,
) -> dict[str, Any]:
    """The run record under ``--out``: read back and checked when it exists, otherwise created for this unit.

    ``content_digest`` is the digest of what the unit's record checks: its plan, or its image.
    ``run_identity`` is the run's id and who opened it. A run this CLI opened
    on its own takes its id from what its first unit checked, so a later unit keeps
    the id the run file names. A run a server opened has one id, and a run file
    that names another is refused, as is one that names another kind of run.
    The first stage fixes which stages the run expects (``stages``) and which
    units file the project declares (``units_file``). A later invocation whose
    project declares other stages or another units file is refused.
    """
    if not layout.run_file.exists():
        return {
            "apiVersion": API_VERSION,
            "kind": RUN_KIND,
            "run": run_identity,
            "environment": environment,
            "units_file": units_file,
            "units": {},
            **stages.as_record(),
            "started_at": started_at,
            "exit_codes": {},
        }
    run = _read(layout.run_file)
    recorded = run["run"]
    if recorded["opened_by"] != run_identity["opened_by"] or (
        run_identity["opened_by"] != "local" and recorded != run_identity
    ):
        raise IntegrityError(
            f"{layout.run_file}: This file names a different run from this one. Give a new folder with --out."
        )
    check_same_scope(run, stages, str(layout.run_file))
    if run["units_file"] != units_file:
        raise InvalidInputError(
            f"{layout.run_file}: The project's units file differs from the one this run started with. "
            "Give a new folder with --out."
        )
    recorded = run["units"].get(layout.unit)
    if recorded is not None and recorded["content_digest"] != content_digest:
        raise InvalidInputError(
            f"{layout.run_file}: Unit {layout.unit!r} was recorded with a different plan or image. "
            "Give a new folder with --out."
        )
    if run["environment"] != environment:
        raise InvalidInputError(
            f"{layout.run_file}: This run is recorded for environment {run['environment']!r}, not {environment!r}."
        )
    return run


def fix_change(run: dict[str, Any], layout: OutLayout, plan: PlanDigest) -> dict[str, Any]:
    """Fix the unit's change: its digest over the unit's plan in the run's environment. Return the updated run.

    Each unit has its own change, so units can be planned, approved and
    applied one after another in one run. ``plan`` is the plan the
    unit's record checked. The run must list the unit with that plan, so the
    change always covers the plan being approved.
    """
    unit = run["units"].get(layout.unit)
    if unit is None or unit["content_digest"] != plan.value:
        raise InvalidInputError(
            f"{layout.run_file}: This file does not list unit {layout.unit!r} with the plan that its record checked. "
            "Give a new folder with --out."
        )
    digest = plan.change_digest(layout.unit, run["environment"])
    units = {**run["units"], layout.unit: {**unit, "change_digest": digest}}
    return {**run, "units": units}


def fix_image_change(
    run: dict[str, Any], layout: OutLayout, *, image_digest: str, change_digest: str
) -> dict[str, Any]:
    """Fix the change of a unit whose record starts at its pre-deploy stage: an image deployed to the run's
    environment. Return the updated run. A unit whose change is already fixed is refused, as a second change for
    one unit would be."""
    unit = run["units"].get(layout.unit) or {"content_digest": image_digest, "change_digest": None, "stages": {}}
    if unit["change_digest"] is not None:
        raise InvalidInputError(
            f"{layout.run_file}: This folder already holds a change for unit {layout.unit!r}. "
            "Give a new folder with --out."
        )
    units = {**run["units"], layout.unit: {**unit, "change_digest": change_digest}}
    return {**run, "units": units}


def check_change_open(run: dict[str, Any], layout: OutLayout) -> None:
    """Refuse to plan a unit again once its change is fixed.

    A unit whose record already has a later stage is refused before this. So
    this check catches a unit whose record went missing after its pre-deploy
    stage. Planning it again would start a second change for one unit.
    """
    unit = run["units"].get(layout.unit)
    if unit is not None and unit["change_digest"] is not None:
        raise InvalidInputError(
            f"{layout.run_file}: This folder already holds a change for unit {layout.unit!r}, but its record is "
            "missing. Give a new folder with --out."
        )


def record_stage(
    run: dict[str, Any],
    layout: OutLayout,
    stage: Stage,
    *,
    content_digest: str,
    exit_code: ExitCode,
    enforcement_mode: str,
) -> dict[str, Any]:
    """Extend the run record with this unit's stage result and write it; no recorded code ever goes down."""
    units = {name: {**unit, "stages": dict(unit["stages"])} for name, unit in run["units"].items()}
    unit = units.setdefault(layout.unit, {"content_digest": content_digest, "change_digest": None, "stages": {}})
    stages: dict[str, Any] = unit["stages"]
    stages[stage.value] = {
        "exit_code": int(_at_least(exit_code, stages.get(stage.value, {}).get("exit_code"))),
        "enforcement_mode": enforcement_mode,
    }
    codes = dict(run["exit_codes"])
    codes[stage.value] = int(_at_least(exit_code, codes.get(stage.value)))
    updated = {**run, "units": units, "exit_codes": codes}
    _write_readable(layout.run_file, updated)
    return updated


def _at_least(code: ExitCode, previous: int | None) -> ExitCode:
    return code if previous is None else highest([code, ExitCode(previous)])


def write_unit_record(layout: OutLayout, document: dict[str, Any]) -> None:
    """Write the unit's ``unit.json``, indented: no digest covers it."""
    _write_readable(layout.unit_file, {"apiVersion": API_VERSION, "kind": UNIT_KIND, **document})


def write_stage_record(layout: OutLayout, stage: Stage, document: dict[str, Any]) -> None:
    """Write the stage's ``stage.json``, indented: no digest covers it."""
    _write_readable(layout.stage_file(stage), document)


def write_summary(layout: OutLayout, stage: Stage, document: dict[str, Any]) -> None:
    """Write the stage's ``summary.json``, indented: no digest covers it."""
    _write_readable(layout.summary_file(stage), document)


def write_record(layout: OutLayout, document: dict[str, Any]) -> None:
    """Write the unit's record ``car.json``, in canonical JSON, the one form its integrity block covers."""
    _write(layout.car_file, document)
