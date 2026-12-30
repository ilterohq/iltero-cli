"""The plan profile: what every context at the plan stage is built from, and which resources are subjects.

The normalized plan is redacted here, once, as a whole; every context is a
slice of that one redacted tree, so nothing a context carries has escaped
redaction. The plan's table of contents — one line per managed resource
with its type and planned action — goes into every context; the subjects
are the lines that describe a resource that will exist after the change.
A data source is read, not managed; a deposed object is the old copy of a
resource being replaced; a resource whose address, type, provider or module
was hidden by redaction, or does not fit the contract's bounds, cannot be
named — none of them is indexed, and each is listed with its reason so the
record can say what was not evaluated. A resource the plan removes is
indexed (it is part of the change) but has no state to check.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol

from iltero_schemas.canonical import DIGEST_PREFIX
from iltero_schemas.categories import UNCATEGORIZED
from iltero_schemas.categories.common.shipped import RESOURCE_CATEGORIES_DIGEST, categories_of_digest
from iltero_schemas.categories.common.table import CategoryTable
from iltero_schemas.models.common.assertion import Stage, Target
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context_parts import ResourceTypeNotReviewed
from iltero_schemas.models.common.coverage_gaps import ProviderSourceGap
from iltero_schemas.models.common.coverage_parts import ExclusionReason
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.iac.plan_coverage import plan_exclusions, provider_source_gaps
from iltero_schemas.models.iac.plan_exclusions import NamedTypes, named_resource_types_of_targets
from iltero_schemas.models.iac.stage_assertions import stage_targets
from iltero_schemas.models.iac.tool_names import IacTool as IacToolName
from iltero_schemas.models.iac.tools.variants import PLAN_NAMING
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.artifacts.writer import ARTIFACT_SUBJECT
from iltero.assurance.file_names import recorded_file_name
from iltero.assurance.iac.readings import PlanDigest, PlanReading
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.redaction.refusing import redact_or_refuse
from iltero.assurance.run.digest_rule import DigestRule
from iltero.assurance.run.explain import stage_word
from iltero.core.exceptions import IntegrityError
from iltero.core.fs import sha256_of

OBSERVATION_SUBJECT = "observation"
# Actions after which the resource no longer exists: nothing to assert about.
REMOVING_ACTIONS = frozenset({"delete", "forget"})
UNCHANGED = "no-op"
# What stands for the category of a resource whose type the tool's table does not name.
UNKNOWN_CATEGORY: Final = ResourceTypeNotReviewed.model_validate(
    {"__unknown": True, "reason": "resource_type_not_reviewed"}
)
# What a context's ``resource`` copies from the redacted plan, in the order the contract lists them. ``tool_data``
# is what only the IaC tool says about the resource, in the contract's shape for that tool.
_RESOURCE_FIELDS = ("name", "module", "action", "before", "after", "related", "tool_data")
# The four digests every part that names a plan carries.
DIGEST_FIELDS = ("digest", "digest_version", "artifact_digest", "artifact_digest_source")


class PlanView(Protocol):
    """A redacted plan as contexts are cut from it: its tree, its resources, its digests and its tool.

    The plan stage reads one from the plan it is given (``PlanFacts``); a
    later stage reads the one the plan stage kept, so every stage's contexts
    describe the plan that was checked, by the same rules.
    """

    @property
    def tree(self) -> dict[str, Any]: ...

    @property
    def resources(self) -> list[dict[str, Any]]: ...

    @property
    def iac_tool(self) -> IacTool: ...

    @property
    def redacted_plan(self) -> Any:
        """The tool's own plan, redacted as the plan stage keeps it. The contract decides what is left out from it."""
        ...

    @property
    def resource_categories_digest(self) -> str:
        """The digest of the resource categories the plan's inputs are written with."""
        ...

    def digests(self) -> dict[str, Any]: ...


@dataclass(frozen=True)
class SavedPlanFile:
    """The saved plan file as a record names it: the digest of its bytes and its name. The record keeps no copy."""

    digest: str
    name: str


def saved_plan_file(saved_plan: Path | None) -> SavedPlanFile | None:
    """The saved plan file the runner was given, or ``None`` when none was given."""
    if saved_plan is None:
        return None
    # The name is checked first, so a file the record cannot name is refused before it is read.
    name = recorded_file_name(saved_plan, "--saved-plan")
    return SavedPlanFile(DIGEST_PREFIX + sha256_of(saved_plan), name)


@dataclass(frozen=True)
class PlanFacts:
    """The redacted plan and its digests: the one source every plan-stage context is cut from."""

    observation: Redacted
    digest: PlanDigest
    saved_plan: SavedPlanFile | None
    # The IaC tool that wrote the plan.
    iac_tool: IacTool
    # The tool's own plan, redacted exactly as the plan stage keeps it.
    kept_copy: Redacted
    # The digest of the resource categories: this release's for a plan being checked, the record's for one read back.
    resource_categories_digest: str

    @property
    def redacted_plan(self) -> Any:
        """The tool's own plan, redacted, as the plan stage keeps it."""
        return self.kept_copy.tree

    @property
    def artifact_digest(self) -> str | None:
        """The digest of the saved plan file, when the runner was given that file."""
        return None if self.saved_plan is None else self.saved_plan.digest

    @property
    def artifact_file_name(self) -> str | None:
        """The saved plan file's name, without its directories, when the runner was given that file."""
        return None if self.saved_plan is None else self.saved_plan.name

    @property
    def context_digest(self) -> str:
        """The digest of the whole redacted plan; what coverage names as the source its subjects were counted from."""
        return self.observation.report.subject["digest"]

    @property
    def tree(self) -> dict[str, Any]:
        tree: dict[str, Any] = self.observation.tree
        return tree

    @property
    def resources(self) -> list[dict[str, Any]]:
        resources: list[dict[str, Any]] = self.tree["resources"]
        return resources

    def digests(self) -> dict[str, Any]:
        """The plan's four digests, as every part that names a plan carries them: one builder, one shape."""
        # The saved plan file has a digest only when it was given.
        source = "saved_plan" if self.artifact_digest is not None else "not_provided"
        values = (self.digest.value, self.digest.version, self.artifact_digest, source)
        return dict(zip(DIGEST_FIELDS, values, strict=True))


def plan_facts(
    outcome: PlanReading,
    iac_tool: IacTool,
    policy: RedactionPolicy,
    *,
    digests: DigestRule,
    saved_plan: SavedPlanFile | None,
) -> PlanFacts:
    """Redact the normalized plan that ``iac_tool`` read, and name it by its digest under the run's rule ``digests``.
    ``saved_plan`` is the saved plan file, when it was given."""
    observation = redact_or_refuse(
        outcome.observation,
        outcome.marks,
        policy,
        subject=OBSERVATION_SUBJECT,
        what="the plan",
        anchors=outcome.anchors,
        known_sensitive=outcome.sensitive_values,
        names=(),
        shown_settings=outcome.shown_settings,
    )
    # The plan the stage keeps, so what is left out is decided from the plan a reader holds. In a local run,
    # the plan's digest is the digest of this very copy.
    kept_copy = redact_plan(outcome, policy, what="the plan")
    digest = plan_digest(outcome, digests, lambda: kept_copy.tree)
    return PlanFacts(observation, digest, saved_plan, iac_tool, kept_copy, RESOURCE_CATEGORIES_DIGEST)


def plan_digest(outcome: PlanReading, digests: DigestRule, kept_copy: Callable[[], Any]) -> PlanDigest:
    """The digest of the plan ``outcome`` holds, under the run's rule ``digests``. ``kept_copy`` gives the plan as the
    record keeps it, for a rule that digests that copy."""
    # The reader refused a plan with a value that has no canonical form, so the rule can digest every plan it is given.
    value, version = digests.plan(outcome.tool, outcome.document, kept_copy)
    return PlanDigest(value, version, outcome.tool)


def redact_plan(outcome: PlanReading, policy: RedactionPolicy, *, what: str) -> Redacted:
    """The tool's own plan as the record keeps it: redacted by ``policy`` and by the tool's own marks."""
    return redact_or_refuse(
        outcome.document,
        outcome.document_marks,
        policy,
        subject=ARTIFACT_SUBJECT,
        what=what,
        anchors=outcome.document_anchors,
        known_sensitive=outcome.sensitive_values,
        names=outcome.document_names,
        shown_settings=outcome.document_shown_settings,
    )


@dataclass(frozen=True)
class PlanEntry:
    """One line of the plan's table of contents."""

    position: int
    id: str
    # The provider's short name, such as ``aws``.
    provider: str
    type: str | None
    # The type's neutral category, from the tool's table. It is ``uncategorized`` for a type reviewed as in none, and
    # the unknown marker for a type nobody reviewed. It is None when the provider has no categories at all.
    category: str | dict[str, Any] | None
    action: str
    module: str | None

    def index_entry(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "provider": self.provider,
            "type": self.type,
            "category": self.category,
            "action": self.action,
            "module": self.module,
        }


@dataclass(frozen=True)
class Excluded:
    """A plan resource that is not in the table of contents, and why."""

    plan_index: int
    id: str | None
    reason: ExclusionReason

    def as_dict(self) -> dict[str, Any]:
        return {"plan_index": self.plan_index, "id": self.id, "reason": self.reason}


@dataclass(frozen=True)
class PlanIndex:
    """The plan's table of contents and the resources left out of it."""

    entries: list[PlanEntry]
    excluded: list[Excluded]
    # The resources in scope whose provider source no reviewed category table describes, counted by kind of
    # gap and source.
    provider_gaps: list[ProviderSourceGap]

    @property
    def changed(self) -> list[PlanEntry]:
        """What the plan changes: every entry but the unchanged ones."""
        return [entry for entry in self.entries if entry.action != UNCHANGED]

    @property
    def subjects(self) -> list[PlanEntry]:
        """What can be evaluated: every entry that describes a resource existing after the change."""
        return [entry for entry in self.entries if entry.action not in REMOVING_ACTIONS]

    @property
    def removed(self) -> list[PlanEntry]:
        """Indexed, but gone after the change: nothing to evaluate."""
        return [entry for entry in self.entries if entry.action in REMOVING_ACTIONS]


class TargetedRule(Protocol):
    """A rule a stage runs, as far as the plan's scope needs it: what its document says it is about."""

    @property
    def declared_target(self) -> Target: ...


def named_types_of(tool: IacToolName, rules: Iterable[TargetedRule]) -> NamedTypes:
    """The resource types the ``rules`` of a stage name, each with its provider's short name.

    A resource of such a type stays in scope, so the rule that names it evaluates it. The contract decides which types
    a target names (``named_resource_types_of_targets``), for a compiled assertion and a rule written by hand alike.
    """
    return named_resource_types_of_targets(tool, (rule.declared_target for rule in rules))


def recorded_named_types(car: CAR, stage: Stage, files: KeptFiles, tool: IacToolName) -> NamedTypes:
    """The resource types named by the rules that ``stage`` of ``car`` ran, read from the documents the stage kept.

    Any reader of the record reads them the same way (``stage_targets``). A rule whose document the stage did not keep
    names no type here.
    """
    # The second value lists the rules whose document the stage did not keep. Verification reports those, so it is not
    # needed here.
    targets, _ = stage_targets(car, stage, files)
    return named_resource_types_of_targets(tool, targets)


@dataclass(frozen=True)
class RecordedRule:
    """A rule a stage of a record ran, as far as the plan's scope needs it."""

    declared_target: Target


def recorded_rules(car: CAR, stage: Stage, files: KeptFiles) -> list[RecordedRule]:
    """The rules that ``stage`` of ``car`` ran, read from the documents the stage kept. A plan indexed with these rules
    has the scope that stage gave it, so a rule whose document was not kept is refused."""
    targets, not_kept = stage_targets(car, stage, files)
    if not_kept:
        raise IntegrityError(
            f"The record does not hold the document of an assertion the {stage_word(stage.value)} stage evaluated."
        )
    return [RecordedRule(target) for target in targets]


def index_plan(facts: PlanView, named_types: NamedTypes) -> PlanIndex:
    """Walk the redacted plan once: index every resource the stage evaluates, list every other one with its reason.

    What is left out, and the provider sources no category table describes, are the contract's own decisions
    (``plan_exclusions``, ``provider_source_gaps``), made on the plan the stage keeps. So the CLI and every reader
    decide them the same way. ``named_types`` are the resource types the stage's rules name (``named_types_of``).
    """
    tool = facts.iac_tool.name
    table = categories_of_digest(facts.resource_categories_digest)
    try:
        left_out = plan_exclusions(tool, facts.redacted_plan, named_types)
        provider_gaps = provider_source_gaps(table, tool, facts.redacted_plan, left_out, named_types)
    except ValueError:
        # Only a plan changed after its stage kept it names a resource this way.
        raise IntegrityError(
            "The kept plan names a resource by a value that is neither text nor a redaction marker."
        ) from None
    for item in left_out:
        # The kept plan and the plan's facts are read from one list of resources, in one order. A text address that
        # differs means one of the two files changed after the plan stage kept it.
        named = facts.resources[item.plan_index]["address"] if item.plan_index < len(facts.resources) else None
        if item.id is not None and isinstance(named, str) and named != item.id:
            raise IntegrityError(
                f"The kept plan and the plan's facts name different resources at position {item.plan_index}."
            )
    excluded = [Excluded(item.plan_index, item.id, item.reason) for item in left_out]
    out_of_scope = {item.plan_index for item in left_out}
    entries: list[PlanEntry] = []
    for position, resource in enumerate(facts.resources):
        if position in out_of_scope:
            continue
        provider = PLAN_NAMING[tool].provider_short_name(resource.get("provider"))
        if provider is None:
            # The contract's rule leaves out every resource whose provider has no short name.
            raise ValueError(f"the plan's resource at {position} has no provider short name")
        resource_type = resource.get("type")
        category = resource_category(table, tool, provider, resource_type)
        entries.append(
            PlanEntry(
                position,
                resource["address"],
                provider,
                resource_type,
                category,
                resource["action"],
                resource.get("module"),
            )
        )
    return PlanIndex(entries, excluded, provider_gaps)


def resource_category(
    table: CategoryTable, tool: IacToolName, provider: str, resource_type: str | None
) -> str | dict[str, Any] | None:
    """The neutral category of a resource, from what ``table`` holds for ``tool``.

    A provider with no categories has none (``None``). A type that was reviewed and is in no category gets
    ``uncategorized``. A type nobody reviewed gets the unknown marker, so a check that selects resources by category is
    undecided for it rather than skipping it.
    """
    if provider not in table.categories:
        return None
    if resource_type is not None and table.is_uncategorized(tool, provider, resource_type):
        return UNCATEGORIZED
    category = None if resource_type is None else table.category_of(tool, provider, resource_type)
    return UNKNOWN_CATEGORY.model_dump(mode="json", by_alias=True) if category is None else category


def resource_block(facts: PlanView, entry: PlanEntry) -> dict[str, Any]:
    """The ``resource`` part of a context: the entry's resource as the redacted plan describes it."""
    resource = facts.resources[entry.position]
    block: dict[str, Any] = {"id": entry.id, "provider": entry.provider, "type": entry.type, "category": entry.category}
    block.update({field: resource.get(field) for field in _RESOURCE_FIELDS})
    return block


def redacted_plan_ref(car: CAR, collector: str) -> EvidenceRef | None:
    """The register entry of the tool's own plan, redacted, that ``car``'s plan stage kept; ``None`` without one.

    A plan stage that read scanner reports names it. Otherwise it is the first plan ``collector`` wrote in the
    register: the plan stage registers its plan before any later stage adds another.
    """
    plan = car.stages.get(Stage.PLAN)
    named = None if plan is None or plan.scanners is None else plan.scanners.redacted_plan
    return next(
        (
            ref
            for ref in car.evidence_refs
            if (ref.path == named if named is not None else ref.collector.tool == collector)
        ),
        None,
    )
