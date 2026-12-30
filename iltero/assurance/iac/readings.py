"""What the CLI reads from an infrastructure-as-code tool, in terms that name no tool.

An adapter reads one tool's output: a plan, an apply log or a state. It
returns one of the readings below. The tool also holds a plan, an apply log
and a state to each other, and returns what the deployment did as a
``DeploymentReading``. The rest of the CLI depends on these types, never on
the adapter that made them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Protocol

from iltero_schemas.canonical import change_digest
from iltero_schemas.change_types import IAC_CHANGE, PlanRecord
from iltero_schemas.models.common.checked_content import CheckedPlan, checked_plan
from iltero_schemas.models.iac.deployment import Apply, ApplyTiming, Operation
from iltero_schemas.models.iac.drift_check import Difference
from iltero_schemas.models.iac.tool_names import IacTool as IacToolName
from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.paths import TreePath

from iltero.assurance.iac.identity.candidates import Departure, Found


@dataclass(frozen=True)
class PlanDigest:
    """The digest (fingerprint) of a plan, and the IaC tool and version of the rule that computed it."""

    value: str
    version: str
    tool: IacToolName

    @classmethod
    def of(cls, plan: PlanRecord) -> PlanDigest:
        """The digest of the plan a record names."""
        return cls(plan.digest, plan.digest_version, plan.tool)

    def checked(self) -> CheckedPlan:
        """The plan as the content a record's checks read."""
        return checked_plan(self.value, self.version, self.tool)

    def as_checked_content(self) -> dict[str, str]:
        """The plan as an event names the content it checked."""
        content: dict[str, str] = self.checked().model_dump(mode="json")
        return content

    def change_digest(self, unit: str, environment: str | None) -> str:
        """The digest of the change this plan makes to ``unit`` in ``environment``, which an approval binds to.

        The same plan in another environment, or for another unit, is another change.
        """
        return change_digest(IAC_CHANGE.change_type, unit, environment, self.as_checked_content())


@dataclass(frozen=True)
class StateDigest:
    """The digest (fingerprint) a record names a state by, and the version of the rule that computed it."""

    value: str
    version: str


# The places a reference can be written in, besides an argument of the resource. The ``via`` of a related resource names
# them.
VIA_COUNT: Final = "count"
VIA_FOR_EACH: Final = "for_each"
VIA_DEPENDS_ON: Final = "depends_on"
VIA_PROVISIONER: Final = "provisioner"
VIA_MODULE: Final = "module"
NOT_AN_ARGUMENT: Final = frozenset({VIA_COUNT, VIA_FOR_EACH, VIA_DEPENDS_ON, VIA_PROVISIONER, VIA_MODULE})
# The relation of a resource that sets part of another, such as a bucket's public access block.
CONFIGURES: Final = "configures"
# How a related resource matched when the plan does not show the index its reference uses.
INFERRED_MATCH: Final = "inferred_instance"


@dataclass(frozen=True, repr=False)
class PlanReading:
    """One plan as an adapter read it.

    It holds the normalized plan and the raw document. Each has its marks and
    anchors. Marks say which values the tool flagged. Anchors say where each
    resource's values start.

    The normalized plan, ``observation``, has one shape for every tool. Its
    shared keys are ``format_version``, ``tool_version``, ``complete``, ``applyable``,
    ``resources``, ``unresolved_references``, ``related_copies_omitted`` and
    ``deferred_changes``. Each resource has ``address``, ``module``, ``mode``,
    ``type``, ``name``, ``provider``, ``action``, ``deposed``, ``before``,
    ``after``, ``related`` and ``tool_data``. Each entry of ``related`` has
    ``address``, ``type``, ``relation``, ``via``, ``resource`` and ``tool_data``.
    A reader for a tool without one of these ideas sets that key to ``None``.
    The rest of the CLI reads only these keys.

    ``tool_data`` holds what only the tool says, in the contract's shape for
    that tool. The other keys of ``observation`` are the tool's own, such as
    ``terraform_checks``. The raw ``document`` is the tool's file as it was
    read, so every key in it is the tool's own. The rest of the CLI stores
    these as they are, after redaction, and never looks a value up in them.
    Only the tool's own code does. For example, the Terraform reconciliation
    reads the document's ``resource_changes``, and each resource's ``mode``,
    ``deposed`` and ``tool_data`` in Terraform's meaning.
    """

    # The name of the tool that read the plan, as the tool registry knows it.
    tool: IacToolName
    # The version of the tool that wrote the plan, as the plan names it. It is ``None`` when the plan names none.
    tool_version: str | None
    observation: dict[str, Any]
    marks: tuple[Mark, ...]
    anchors: tuple[TreePath, ...]
    # Where the observation holds a setting shown although its name reads like a credential's, with its resource's type.
    shown_settings: Mapping[TreePath, str]
    document: dict[str, Any]
    document_marks: tuple[Mark, ...]
    document_anchors: tuple[TreePath, ...]
    # Where the document holds a name an author chose, which redaction never tests as a credential's key.
    document_names: tuple[TreePath, ...]
    # The settings of the document that are shown, as ``shown_settings`` gives those of the observation.
    document_shown_settings: Mapping[TreePath, str]
    sensitive_values: tuple[str, ...]
    source_digest: str
    # The operations each resource's change runs, sorted. The order follows ``observation["resources"]``.
    operations: tuple[tuple[Operation, ...], ...]

    def __repr__(self) -> str:
        return f"PlanReading(resources={len(self.observation['resources'])})"


@dataclass(frozen=True)
class Diagnostic:
    """A message the tool wrote about the apply.

    Only the severity, the summary and the address are read. The detail may quote configuration values. The summary is
    as the tool wrote it, so it can hold control characters. It is redacted and cleaned before it is kept.
    """

    severity: str
    summary: str = field(repr=False)
    address: str | None


class ChangeReading(Protocol):
    """One change as an apply log shows it. Each tool's adapter decides what else the change holds."""

    def as_dict(self) -> dict[str, Any]:
        """The change as the stored reading writes it."""
        ...


class ApplyDetail(Protocol):
    """What one tool's apply-log reader keeps beyond the fields every tool shares.

    Only that tool's own code reads it. It checks the type first, and refuses a detail another tool's reader made.
    """

    def as_dict(self) -> dict[str, Any]:
        """The detail as the stored reading writes it, beside the shared fields."""
        ...


@dataclass(frozen=True, repr=False)
class ApplyReading:
    """One apply log as an adapter read it, and the digest of the exact bytes it was read from."""

    # The name of the tool that read the log, as the tool registry knows it.
    tool: IacToolName
    tool_version: str
    changes: tuple[ChangeReading, ...]
    timing: ApplyTiming | None
    diagnostics: tuple[Diagnostic, ...]
    diagnostics_dropped: int
    detail: ApplyDetail
    source_digest: str

    def __repr__(self) -> str:
        return f"ApplyReading(changes={len(self.changes)}, digest={self.source_digest!r})"

    def as_dict(self) -> dict[str, Any]:
        """The reading's fields, with each message in the provider's own words. It is redacted before it is stored, and
        the log itself is never stored."""
        return {
            "tool": self.tool,
            "tool_version": self.tool_version,
            "changes": [change.as_dict() for change in self.changes],
            "timing": None if self.timing is None else self.timing.model_dump(mode="json"),
            "diagnostics": [vars(diagnostic) for diagnostic in self.diagnostics],
            "diagnostics_dropped": self.diagnostics_dropped,
            **self.detail.as_dict(),
        }


class StateDetail(Protocol):
    """What one tool's state reader keeps beyond the fields every tool shares.

    Only that tool's own code reads it. It checks the type first, and refuses a detail another tool's reader made.
    """


@dataclass(frozen=True, repr=False)
class StateReading:
    """Every managed resource of one state, sorted by address, and which state it was."""

    # The name of the tool that read the state, as the tool registry knows it.
    tool: IacToolName
    # The tool's version. It is ``None`` only for a state that was never written to.
    tool_version: str | None
    resources: tuple[Found, ...]
    detail: StateDetail
    source_digest: str
    # Every string of 8 or more characters that the state marks sensitive, on any resource, old copy of a resource,
    # data source or output. The list is used only to hide copies of those strings, and is never kept.
    sensitive_values: tuple[str, ...]
    # The state as the tool wrote it, every value in it. Only the state's digest is taken from it, never kept.
    document: dict[str, Any]

    def __repr__(self) -> str:
        return f"StateReading(resources={len(self.resources)}, digest={self.source_digest!r})"


@dataclass(frozen=True, repr=False)
class DigestedState:
    """A state as an adapter read it, and the digest the record names it by."""

    reading: StateReading
    digest: StateDigest

    def __repr__(self) -> str:
        return f"DigestedState({self.reading!r}, {self.digest!r})"


@dataclass(frozen=True)
class ValuesAfterApply:
    """The values the state after the apply holds for a few resources, read only to check postponed checks again.

    ``resources`` maps an address to its values, in the shape the plan gives a resource's values after the change.
    ``marks`` are the values the tool marks sensitive, each at a path that starts with the resource's address.
    """

    resources: dict[str, dict[str, Any]]
    marks: tuple[Mark, ...]
    # The settings shown although their name reads like a credential's, each at such a path, with its resource's type.
    shown_settings: Mapping[TreePath, str]
    # The whole state these values were read from. Its sensitive values are hidden here wherever they are copied.
    state: StateReading

    def __repr__(self) -> str:
        return f"ValuesAfterApply(resources={len(self.resources)}, digest={self.state.source_digest!r})"


@dataclass(frozen=True)
class DeploymentReading:
    """What the apply did, and what left the state, once the three files were found to be of one apply.

    The apply log's diagnostics are not here. The caller keeps the log's own
    reading and stores it through redaction. What only the tool says about the
    apply, such as how many of the log's lines it could not read, is in
    ``apply.tool_data``, so the record says it too.
    """

    apply: Apply
    departures: tuple[Departure, ...]


@dataclass(frozen=True)
class StateStore:
    """Where a unit's working directory says the IaC tool keeps the unit's state."""

    # Whether the state is lost with the working directory: kept in files inside it, or only in memory.
    local: bool
    # The store in the tool's own words, such as "the s3 backend". A person reads it.
    described: str


@dataclass(frozen=True, repr=False)
class RefreshReading:
    """One refresh-only plan as an adapter read it: the tool's reading of a unit's resources after a deployment.

    The tool read every resource its state holds back from the cloud, and changed nothing. ``differences`` names each
    resource that was changed or gone since the state last recorded it, sorted by address. ``empty_tags_only`` names,
    sorted, each resource whose only difference is that its tags were not set and now read as empty. It is not in
    ``differences``. ``state`` is the state as the tool read it back. Only addresses are kept: no value of a resource,
    and no copy of the plan.
    """

    # The name of the tool that read the resources, as the tool registry knows it.
    tool: IacToolName
    tool_version: str
    # When the tool took the reading, as it wrote the time into the plan.
    taken_at: str
    differences: tuple[tuple[str, Difference], ...]
    empty_tags_only: tuple[str, ...]
    state: StateReading
    source_digest: str

    def __repr__(self) -> str:
        return f"RefreshReading(differences={len(self.differences)}, digest={self.source_digest!r})"
