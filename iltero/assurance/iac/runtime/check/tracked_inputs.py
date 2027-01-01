"""What the runtime check of a run the server opened is given, and what every unit of the run shares once read.

Much of it names cloud accounts and deployed resources, so those fields are left out of each value's printed form.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.cloud_accounts import ExpectedAccounts
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.identity_resolution import AppliedIndex
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.iac.runtime.check.reading import CheckedReading
from iltero.assurance.iac.runtime.check.resolution import ResolvedReading
from iltero.assurance.run.origin import CurrentUnitsKnownFrom, RunTerms, ServedRules, ServedScannerCheckMapping


@dataclass(frozen=True)
class TrackedCheckInputs:
    """Everything the stage is given. The command asks the server, and the stage opens no connection."""

    # The scanner that read the deployed resources.
    scanner: str
    # The report the scanner wrote. ``None`` when the pipeline says it wrote none.
    report: Path | None
    # The bundle the server served, already checked against the run's settings and its signature.
    rules: ServedRules
    # The scanner check mapping the server served, already checked in the same way.
    scanner_check_mapping: ServedScannerCheckMapping
    # What the server fixed for the run, from the answer that gave the first run token. Its server time is the
    # provisional reference time of every record, until a unit's own token gives the record its time.
    terms: RunTerms
    # The name of every unit the run covers, the unit of the first token included.
    units: tuple[str, ...]
    # The run settings' entry for each applied identities document the server served.
    applied_identities: tuple[AppliedIdentities, ...] = field(repr=False)
    # The bytes of those documents by digest, exactly as served.
    documents: Mapping[str, bytes] = field(repr=False)
    # The cloud accounts the run settings expect the environment's resources to be in.
    expected_cloud_accounts: tuple[ExpectedAccounts, ...] = field(repr=False)
    # The units the server names as having no applied identities document.
    units_without_applied_identities: tuple[str, ...]
    # How the server knows which units are current.
    current_units_known_from: CurrentUnitsKnownFrom
    # What to hide in every file the run keeps.
    policy: RedactionPolicy
    # The commit, branch and repository the project's files are at.
    source: Source
    # The project's folder relative to the repository's root.
    project_directory: str
    # The git tree of that folder at the commit.
    project_tree: dict[str, str]
    # The environment the user named, or ``None``. It must be the one the server opened the run for.
    environment: str | None
    # Who is running the check.
    executor: Executor
    # The folder the records are written under.
    out_dir: Path
    # A private folder for working files.
    scratch: Path
    # The units file the project declares, as the run records it, or ``None``.
    units_file: dict[str, Any] | None
    # Gives the keys that each finished record is checked with.
    signing_keys_source: SigningKeysSource
    # The unit that opened the run, when the server knows no deployment of it.
    unknown_opening_unit: str | None = None


@dataclass(frozen=True)
class SharedReading:
    """What every unit of the run shares."""

    inputs: TrackedCheckInputs
    observed_at: str
    compiled: CompiledSet
    checked: CheckedReading = field(repr=False)
    index: AppliedIndex = field(repr=False)
    resolved: ResolvedReading = field(repr=False)
    # The identity of every resource the reading names.
    named: set[tuple[str, str, str]] = field(repr=False)
    # When the reading says the resources were read, or ``None`` for the empty reading.
    read_at: str | None
