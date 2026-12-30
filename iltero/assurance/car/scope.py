"""What a record claims about its own scope, checked against what it retained.

Replay re-runs the checks a record says it evaluated. Before that, this module
asks whether those were all the checks there should have been. Each stage
counts its subjects in its own way, and names that way in its coverage
(``subjects_in_scope.counted_from``):

- the plan stage counts the plan's resources, so the plan the record kept
  says which resources each rule is about;
- the runtime stage counts the resources its reading of the environment names. In a run the server opened, the
  resolutions the record keeps say which resources each rule is about. In a run the tool opened, which resolves
  nothing, the report the record kept says it;
- the post-deploy stage counts one subject, the deployment of the record's
  unit, so each of its rules is about that one subject.

A stage that counts its subjects in a way this build does not know is
reported as a difference, never skipped.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from iltero_schemas.canonical import digest, digest_of
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.coverage_gaps import Gap, PlanIndexGap, ProviderSourceGap
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.stages import RUNTIME_READING, SCOPE_COUNTED_FROM
from iltero_schemas.redaction.common.apply import Redacted, RedactionReport
from pydantic import TypeAdapter

from iltero.assurance.adapters._io import load_json
from iltero.assurance.car.change import iac_change
from iltero.assurance.car.coverage import PLAN_GAP_KINDS, PLAN_SUBJECTS_COUNTED_FROM, plan_gaps
from iltero.assurance.car.difference import Difference
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.record_package import MAX_MEMBER_BYTES, read_member, resolve_member
from iltero.assurance.car.rederive import Rules
from iltero.assurance.car.resolutions import Resolutions
from iltero.assurance.context.builder import targets
from iltero.assurance.context.subjects import recorded_name
from iltero.assurance.iac.context.plan import (
    PlanFacts,
    SavedPlanFile,
    index_plan,
    recorded_named_types,
    redacted_plan_ref,
)
from iltero.assurance.iac.readings import PlanDigest
from iltero.assurance.iac.runtime.subjects import kept_targets, local_subjects, resolved_subjects
from iltero.assurance.iac.tools import plan_tool_of

# What a difference says was found instead of what the record claims.
NOT_RETAINED = "not retained by the record"
# What a difference says was found when the kept files do not give a rule's target.
NO_TARGET = "the record does not keep this rule's target"
# What a difference says was found when the kept report and mappings of a runtime stage do not give a reading.
NO_READING = "no reading from the kept report and scanner check mappings"
# What a difference says was found when the resolution files of a runtime stage do not give every resolution.
NO_RESOLUTIONS = "no resolutions from the files of a runtime check that the record keeps"

_GAPS: TypeAdapter[list[Gap]] = TypeAdapter(list[Gap])

# The subjects each rule of one stage is about, or the reason they cannot be known.
SubjectsOf = Callable[[Record, Rules, Stage, Resolutions | None], "dict[str, set[str]] | Difference"]


def _facts_of(record: Record) -> PlanFacts | None:
    """The redacted plan the record's inputs were cut from, when the record cites it."""
    change = iac_change(record.car)
    recorded = change.plan.context_digest
    ref = next((ref for ref in record.car.evidence_refs if ref.digest == recorded), None)
    if ref is None:
        return None
    tree = load_json(resolve_member(record.root, ref.path), max_bytes=MAX_MEMBER_BYTES, markers_allowed=True).document
    if digest_of(tree) != recorded:
        return None
    report = RedactionReport(
        policy={}, subject={"kind": "observation", "digest": recorded}, redacted=[], unknown=[], exempted=[]
    )
    plan = change.plan
    plan_digest = PlanDigest(plan.digest, plan.digest_version, plan.tool)
    tool = plan_tool_of(plan.tool, (entry.collector.tool for entry in record.car.evidence_refs))
    saved_plan = None
    if plan.artifact_digest is not None and plan.artifact_file_name is not None:
        saved_plan = SavedPlanFile(plan.artifact_digest, plan.artifact_file_name)
    kept = redacted_plan_ref(record.car, tool.plan_collector)
    if kept is None:
        return None
    path = resolve_member(record.root, kept.path)
    if not path.is_file() or digest(path.read_bytes()) != kept.digest:
        return None
    redacted = load_json(path, max_bytes=MAX_MEMBER_BYTES, markers_allowed=True).document
    kept_report = RedactionReport(
        policy={}, subject={"kind": "artifact", "digest": kept.digest}, redacted=[], unknown=[], exempted=[]
    )
    return PlanFacts(
        Redacted(tree, report),
        plan_digest,
        saved_plan,
        tool,
        Redacted(redacted, kept_report),
        plan.resource_categories_digest,
    )


def _plan_subjects(
    record: Record, rules: Rules, stage: Stage, resolutions: Resolutions | None
) -> dict[str, set[str]] | Difference:
    """Each rule is about the resources of the retained plan it targets."""
    facts = _facts_of(record)
    if facts is None:
        plan = iac_change(record.car).plan.context_digest
        return Difference(
            stage=stage.value,
            assertion_id="plan",
            subject=None,
            field="context_digest",
            recorded=plan,
            replayed=NOT_RETAINED,
        )
    named_types = recorded_named_types(record.car, stage, record_kept_files(record), facts.iac_tool.name)
    index = index_plan(facts, named_types)
    changed = _gaps_not_of_the_plan(record, stage, plan_gaps(facts, index))
    if changed is not None:
        return changed
    return {
        assertion_id: {
            entry.id for entry in index.subjects if targets(rules.rules[assertion_id], entry, facts.iac_tool.name)
        }
        for assertion_id in rules.stages[stage]
    }


def _gaps_not_of_the_plan(record: Record, stage: Stage, expected: list[dict[str, Any]]) -> Difference | None:
    """Whether the stage's coverage lists other plan gaps than the kept plan gives (``expected``)."""
    # Both sides are read as the contract's gaps, so a field left out and a field that is null are the same.
    given = [gap.model_dump(mode="json") for gap in _GAPS.validate_python(expected)]
    recorded = [
        gap.model_dump(mode="json")
        for gap in record.car.stages[stage].coverage.gaps
        if gap.kind in PLAN_GAP_KINDS or isinstance(gap, PlanIndexGap | ProviderSourceGap)
    ]
    if recorded == given:
        return None
    return Difference(stage.value, "plan", None, "coverage.gaps", recorded, given)


def _unit_subject(
    record: Record, rules: Rules, stage: Stage, resolutions: Resolutions | None
) -> dict[str, set[str]] | Difference:
    """Each rule is about one subject: the record's unit (its change, or its deployment)."""
    return {assertion_id: {record.car.unit} for assertion_id in rules.stages[stage]}


def _runtime_subjects(
    record: Record, rules: Rules, stage: Stage, resolutions: Resolutions | None
) -> dict[str, set[str]] | Difference:
    """Each rule is about the resources of the unit that its target selects among the record's resolutions. In a run
    the tool opened, it is about the resources the kept report names of a type its target selects."""
    change = record.car.change
    if not isinstance(change, IacRuntimeCheck):
        return Difference(stage.value, "change", None, "activity", change.activity, "not a runtime check")
    targets_by_id = kept_targets(record, stage, rules.stages[stage])
    for assertion_id in rules.stages[stage]:
        if targets_by_id.get(assertion_id) is None:
            return Difference(stage.value, assertion_id, None, "target", "none", NO_TARGET)
    if record.car.run.opened_by == "local":
        # A run the tool opened resolves nothing, so each resource its report names of a selected type is a subject by
        # its cloud identifier alone.
        named = local_subjects(record, change, targets_by_id, rules.stages[stage])
        if named is None:
            scanners = record.car.stages[stage].scanners
            report = "none" if scanners is None or not scanners.reports else scanners.reports[0].report_digest
            return Difference(stage.value, "report", None, "report_digest", report, NO_READING)
        return named
    resolved = resolved_subjects(targets_by_id, rules.stages[stage], resolutions)
    if resolved is None:
        return Difference(stage.value, "resolutions", None, "resolutions", "none", NO_RESOLUTIONS)
    return resolved


# How to find a stage's subjects, by the way the stage says it counted them. A new stage needs an entry here.
SUBJECTS_BY_COUNTED_FROM: dict[str, SubjectsOf] = {
    PLAN_SUBJECTS_COUNTED_FROM: _plan_subjects,
    RUNTIME_READING: _runtime_subjects,
    SCOPE_COUNTED_FROM[TargetKind.CHANGE]: _unit_subject,
    SCOPE_COUNTED_FROM[TargetKind.DEPLOYMENT]: _unit_subject,
    SCOPE_COUNTED_FROM[TargetKind.ARTIFACT]: _unit_subject,
}


def expected_subjects(
    record: Record, rules: Rules, resolutions: Resolutions | None
) -> tuple[dict[str, set[str]], list[Difference]]:
    """Which subjects each rule is about, and every stage whose subjects cannot be known here. ``resolutions`` are what
    the record's resolution files gave, read once by the checks of the record."""
    expected: dict[str, set[str]] = {}
    unknown: list[Difference] = []
    for stage in rules.stages:
        counted_from = record.car.stages[stage].coverage.subjects_in_scope.counted_from
        find = SUBJECTS_BY_COUNTED_FROM.get(counted_from)
        found = (
            Difference(
                stage=stage.value,
                assertion_id=stage.value,
                subject=None,
                field="scope",
                recorded=counted_from,
                replayed="not a way of counting this version of the CLI can check",
            )
            if find is None
            else find(record, rules, stage, resolutions)
        )
        if isinstance(found, Difference):
            unknown.append(found)
        else:
            expected.update(found)
    return expected, unknown


def recorded_subjects(events: Iterable[AssuranceEvent]) -> dict[str, set[str | None]]:
    """The subjects each assertion was evaluated about in ``events``, by the assertion's id."""
    recorded: dict[str, set[str | None]] = defaultdict(set)
    for event in events:
        recorded[event.assertion.id].add(recorded_name(event.subject))
    return recorded


def scope_differences(
    record: Record, rules: Rules, recorded: Mapping[str, set[str | None]], resolutions: Resolutions | None
) -> list[Difference]:
    """The record evaluated every subject its rules are about, so "nothing in scope" cannot hide a check.

    Anything the record left out, or a claim that it had nothing to check when
    what it retained says otherwise, is a difference. ``recorded`` gives the subjects each assertion was evaluated about
    in the record's evaluations: the ones it lists, or, for a runtime check's record, the ones read from its files.
    ``resolutions`` are what its resolution files gave.
    """
    expected, differences = expected_subjects(record, rules, resolutions)
    stage_of = {assertion_id: stage for stage, ids in rules.stages.items() for assertion_id in ids}
    for assertion_id, subjects in expected.items():
        seen = {subject for subject in recorded.get(assertion_id, set()) if subject is not None}
        if subjects != seen:
            stage = stage_of[assertion_id].value
            differences.append(
                Difference(
                    stage=stage,
                    assertion_id=assertion_id,
                    subject=None,
                    field="subjects",
                    recorded=sorted(seen),
                    replayed=sorted(subjects),
                )
            )
    return differences


@dataclass(frozen=True)
class CitedInput:
    """One evaluation input as the record keeps it: the document, and the size of the bytes that have its digest."""

    document: Any
    size: int


def cited_inputs(record: Record, wanted: set[str]) -> dict[str, Any]:
    """The inputs the record cites under the digests in ``wanted``, each checked against its digest."""
    return {recorded: each.document for recorded, each in sized_inputs(record, wanted).items()}


def sized_inputs(record: Record, wanted: set[str]) -> dict[str, CitedInput]:
    """``cited_inputs``, with the size of each input's bytes."""
    by_digest = {ref.digest: ref for ref in record.car.evidence_refs if ref.digest in wanted}
    inputs: dict[str, CitedInput] = {}
    for recorded, ref in by_digest.items():
        data = read_member(record.root, ref.path)
        document = load_json(resolve_member(record.root, ref.path), max_bytes=MAX_MEMBER_BYTES, markers_allowed=True)
        if digest(data) == recorded and digest_of(document.document) == recorded:
            inputs[recorded] = CitedInput(document.document, len(data))
    return inputs
