"""What the record tests share."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, StageRecord
from iltero_schemas.models.common.kept_files import NO_EVALUATION_FILES, NO_RESOLUTION_FILES, KeptFiles
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

# No kept file at all, for a test whose record's properties read only the record.
NO_KEPT_FILES = KeptFiles(
    scanner_check_mappings={},
    observations={},
    reports={},
    plans={},
    plan_readings={},
    assertions={},
    local_exceptions={},
    served_exceptions={},
    inputs={},
    evaluation_files=NO_EVALUATION_FILES,
    resolution_files=NO_RESOLUTION_FILES,
    identities={},
    build_metadata={},
    attestations={},
    served_bundles={},
    platform_manifests={},
    package_counts={},
    vulnerability_database_metadata={},
    image_indexes={},
)


def write_kept_files(folder: Path, files: Mapping[str, bytes]) -> Path:
    """Write each of a sample record's kept files into ``folder``, at the path its register gives it, and return
    ``folder``."""
    for name, data in files.items():
        target = folder.joinpath(*name.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return folder


def sample_record_folder(name: str, folder: Path) -> Path:
    """The contract's sample record ``name`` laid out under ``folder`` with every file it kept. Return its path."""
    document = json.loads((Path(str(VECTORS)) / "records" / name).read_text(encoding="utf-8"))
    root = write_kept_files(folder, kept_files_of(name))
    (root / "car.json").write_bytes(canonical_bytes(document))
    return root / "car.json"


def expecting_pre_deploy(car: CAR) -> CAR:
    """The record as if the server had opened its run, which expects the pre-deploy stage.

    A run the tool opened leaves that stage out, because only the server supplies what it reads. The copy is not
    validated. Only the reader under test reads it.
    """
    lifecycle = ACTIVITIES[car.change.activity].stages
    expected = [item for item in lifecycle if item in {*car.expected_stages, Stage.PRE_DEPLOY}]
    left_out = [item for item in car.out_of_scope if item.stage is not Stage.PRE_DEPLOY]
    run = car.run.model_copy(update={"opened_by": "server"})
    return car.model_copy(update={"expected_stages": expected, "out_of_scope": left_out, "run": run})


def with_pre_deploy_stage(car: CAR, stage: StageRecord) -> CAR:
    """The record as if the server had opened its run and its pre-deploy stage had reported ``stage``."""
    served = expecting_pre_deploy(car)
    return served.model_copy(update={"stages": {**served.stages, Stage.PRE_DEPLOY: stage}})
