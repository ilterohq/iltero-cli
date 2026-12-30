"""What every infrastructure-as-code tool gives the CLI, in terms that name no tool.

An infrastructure-as-code (IaC) tool plans and applies changes to
infrastructure. Each one the CLI reads is one adapter module that implements
``IacTool``. The registry in ``assurance.iac.tools`` lists them. This
protocol lives apart from that registry because the registry imports the
adapters, and the rest of the CLI must be able to name the protocol without
importing any adapter.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from iltero_schemas.models.iac.deployment import Apply, ChangeOutcome
from iltero_schemas.models.iac.markers import OutcomeUnknown
from iltero_schemas.models.iac.tool_names import IacTool as IacToolName
from iltero_schemas.models.iac.tools.variants import IdentityToolData

from iltero.assurance.iac.readings import (
    ApplyReading,
    DeploymentReading,
    DigestedState,
    PlanReading,
    RefreshReading,
    StateReading,
    StateStore,
    ValuesAfterApply,
)


@dataclass(frozen=True)
class SourceLine:
    """A line of a unit's code: the file, and the line's number, counted from 1."""

    path: Path
    line: int


@dataclass(frozen=True)
class ScannerPlan:
    """The plan a stage kept, as a scanner's results are read against it."""

    # The digest of the kept, redacted plan: an entry of the record's evidence register.
    digest: str
    # The address of every managed resource the plan lists, sorted. A result's resource address resolves to these.
    addresses: list[str]
    # For each resource, the addresses of the resources the plan says configure it.
    configures: Mapping[str, list[str]]
    # For each resource, the paths of its planned values that are known only after the deployment.
    unknown_paths: Mapping[str, list[str]]


class IacTool(Protocol):
    """One IaC tool. It says how to read the tool's files and what the CLI records about them."""

    # The tool's name in the contract. It is the tool's key in the registry, and the record names it.
    name: IacToolName
    # The tool's name as a person writes it. Help text shows it.
    display_name: str
    # The commands that write each file the CLI reads. Help text shows them, so a
    # user knows which file to give.
    # Write each command as a person types it, with an uppercase word for a file the person names.
    plan_json_command: str
    saved_plan_command: str
    apply_log_command: str
    state_json_command: str
    # The commands that write a refresh-only plan: a reading of the deployed resources that changes nothing.
    refresh_plan_command: str
    # The command that prepares a working directory and records where the unit's state is kept.
    setup_command: str
    # The scheme of the identity a resource's address gives a subject. Each tool has its own.
    subject_scheme: str
    # Where a resource of the normalized plan names an address: its own, and any it was renamed from.
    address_fields: tuple[tuple[str, ...], ...]
    # What the record says produced the kept plan.
    plan_collector: str
    # What the record says produced the kept reading of the apply log.
    apply_collector: str

    def read_plan(self, path: Path) -> PlanReading:
        """Read one plan file. A file the tool did not write correctly raises ``InvalidInputError``."""
        ...

    def read_apply_log(self, path: Path) -> ApplyReading:
        """Read one apply log. A log the tool did not write correctly raises ``InvalidInputError``."""
        ...

    def read_state(self, path: Path) -> StateReading:
        """Read one state file. A file the tool did not write correctly raises ``InvalidInputError``."""
        ...

    def read_values_after_apply(self, path: Path, addresses: Iterable[str]) -> ValuesAfterApply:
        """The values one state file holds for each of ``addresses``. An address the state does not hold is left out.

        A file the tool did not write correctly raises ``InvalidInputError``.
        """
        ...

    def read_refresh_plan(self, path: Path) -> RefreshReading:
        """Read one refresh-only plan. A file the tool did not write correctly raises ``InvalidInputError``."""
        ...

    def read_state_store(self, directory: Path, environ: Mapping[str, str]) -> StateStore:
        """Where ``directory``, once set up, says the state is kept. ``environ`` is the environment the tool runs in.

        A record the tool did not write correctly raises ``InvalidInputError``.
        """
        ...

    def set_aside_deletes(self, apply: Apply) -> list[tuple[str, ChangeOutcome | OutcomeUnknown]]:
        """The deletes of old copies that a replacement set aside, by address, with each outcome.

        The apply records them in its tool's own part. A tool that never sets an old copy aside returns none.
        """
        ...

    def errors_reported(self, apply: Apply) -> int:
        """How many errors the apply log reports. An apply that reports one failed, whatever each change's outcome."""
        ...

    def log_cut_short(self, apply: Apply) -> bool:
        """Whether the apply log ends before it says how the apply ended."""
        ...

    def identity_tool_data(self, state: StateReading, apply: Apply | None) -> IdentityToolData:
        """What only this tool says in a resource identities document, from the state and any apply."""
        ...

    def read_deployment(self, plan: PlanReading, log: ApplyReading, state: DigestedState | None) -> DeploymentReading:
        """Hold the applied plan, the apply log and the state to each other, and say what the apply did.

        ``state`` is ``None`` when the pipeline says the tool could not read the
        state after the apply. Otherwise it holds the state and the digest the
        record names it by. Then the log is held to the plan only. The
        readings must come from this tool. Files that are not of one apply
        raise ``InvalidInputError``.
        """
        ...

    def resource_data_after_deployment(self, tool_data: Mapping[str, Any]) -> dict[str, Any]:
        """What only this tool's plan says about a resource, as an input made after the deployment holds it.

        What the plan says of values it did not know yet is left out, because such an input holds the real values.
        """
        ...

    def scanner_plan(self, digest: str, kept_plan: object) -> ScannerPlan:
        """What the kept plan gives a scanner's results: its resources, which ones configure which, and what is unknown.

        ``digest`` is the kept plan's digest. A kept plan the tool did not write raises ``ValueError``.
        """
        ...

    def locate(self, directory: Path, addresses: Iterable[str], boundary: Path) -> dict[str, SourceLine]:
        """The line of code that declares each resource address it can place, from the code in ``directory``.

        It reads no file outside ``boundary``. An address it cannot place is left out.
        """
        ...
