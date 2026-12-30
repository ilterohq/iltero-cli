"""Where a run writes under ``--out``: one layout, every path named once.

``--out`` is the only place a command writes outside the scratch directory,
and nothing under it is ever deleted.

A run holds one record per unit — the part of the infrastructure one plan
covers. Units of one run share an ``--out``. Each unit holds one directory
per stage with its events, the inputs the evaluator saw and the programs it
ran, plus the unit's artifacts and its record.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.models.common.assertion import Stage

RUN_FILE = "run.json"
# The unit's own results in the run, beside its record.
UNIT_FILE = "unit.json"
# The file a stage keeps the bundle a server served it under, in the stage's directory.
SERVED_BUNDLE_FILE = "bundle.tar.gz"
UNITS_DIR = "units"
CONTEXTS_DIR = "contexts"
ARTIFACTS_DIR = "artifacts"
STAGE_FILE = "stage.json"
CAR_FILE = "car.json"
SUMMARY_FILE = "summary.json"
# The redaction policy a record's stages and files were redacted under, kept once, by the plan stage.
REDACTION_POLICY_FILE = "redaction-policy.json"
RESOURCE_IDENTITIES_FILE = "resource-identities.json"
# Notes the CLI leaves when it refuses an attempt, kept as evidence of the attempt.
REFUSED_ATTEMPTS_DIR = "refused-attempts"


@dataclass(frozen=True)
class OutLayout:
    """The paths of one unit's record under ``--out``."""

    out_dir: Path
    unit: str

    @property
    def run_file(self) -> Path:
        return self.out_dir / RUN_FILE

    @property
    def unit_dir(self) -> Path:
        return self.out_dir / UNITS_DIR / self.unit

    @property
    def unit_file(self) -> Path:
        return self.unit_dir / UNIT_FILE

    @property
    def artifacts_dir(self) -> Path:
        return self.unit_dir / ARTIFACTS_DIR

    @property
    def car_file(self) -> Path:
        return self.unit_dir / CAR_FILE

    @property
    def resource_identities_file(self) -> Path:
        return self.unit_dir / RESOURCE_IDENTITIES_FILE

    @property
    def refused_attempts_dir(self) -> Path:
        return self.unit_dir / REFUSED_ATTEMPTS_DIR

    def stage_dir(self, stage: Stage) -> Path:
        return self.unit_dir / stage.value

    def contexts_dir(self, stage: Stage) -> Path:
        return self.stage_dir(stage) / CONTEXTS_DIR

    def stage_file(self, stage: Stage) -> Path:
        return self.stage_dir(stage) / STAGE_FILE

    def summary_file(self, stage: Stage) -> Path:
        """The one-screen summary of a stage, as the command printed it. Each stage keeps its own."""
        return self.stage_dir(stage) / SUMMARY_FILE

    def relative(self, path: Path) -> str:
        """``path`` as the record names it: relative to ``--out``, with ``/`` separators."""
        return path.relative_to(self.out_dir).as_posix()
