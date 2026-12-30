"""Coverage: the denominator every verdict is read against.

"46 pass, 1 fail" is not evidence without saying how many checks there
were and how the population was enumerated. Coverage names the subjects
in scope and where that number came from, the assertions expected and
where that set came from, how many of each were actually evaluated, the
status counts, and every gap in the population the record knows about —
a plan that was not complete, copies left out for size, references that
resolved to nothing, resources that could not be named. Every count
says where it came from; the sum of the status counts equals the number of
checks the run owed.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import Any, Final

from iltero_schemas import canonical
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.coverage import STATUSES, Coverage
from iltero_schemas.models.common.coverage_gaps import (
    IDENTITY_REASONS,
    SCANNER_RESULT_NOT_REQUIRED,
    SETTINGS_MATCHED_BY_INFERENCE,
    Gap,
    count_of,
    postponed_count,
    sorted_coverage_gaps,
)
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.scanners import ScannerRequirements
from iltero_schemas.models.common.served_exceptions import ExceptedFailure
from iltero_schemas.models.common.stage_counts import evaluated_counts, evaluator_status_counts
from iltero_schemas.models.common.stages import SCOPE_COUNTED_FROM, scope_counted_from
from iltero_schemas.models.common.verdicts import (
    evaluator_did_not_decide_gaps,
    excepted_failure_count,
    no_decision_reason_counts,
    stage_verdicts,
)
from iltero_schemas.models.iac.tools.variants import INFERRED_SETTING_COUNTERS
from pydantic import TypeAdapter

from iltero.assurance.context.not_reported import reported
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.runner import StageRun
from iltero.assurance.iac.context.plan import PlanFacts, PlanIndex
from iltero.assurance.run.explain import stage_word
from iltero.assurance.run.origin import AssertionsOrigin
from iltero.core.exceptions import EvaluatorError

# How a stage counts subjects that are the plan's resources. The contract names each way of counting by the
# kind of subject.
# A stage whose subject is the unit (its change, or its deployment) counts that one unit.
PLAN_SUBJECTS_COUNTED_FROM = SCOPE_COUNTED_FROM[TargetKind.RESOURCE]
# Nothing truncates or samples a plan-stage run today: every subject in scope is evaluated.
NOT_TRUNCATED = {"value": False, "limit": None, "reason": None}
NOT_SAMPLED = False


def required_assertion_digest(compiled: CompiledSet) -> str:
    """The digest of the compiled set, as the contract defines it over each ``(id, version, digest)``."""
    return canonical.required_assertion_digest((a.id, a.version, a.document_digest) for a in compiled.assertions)


_GAPS: Final = TypeAdapter(list[Gap])
# The gaps ``plan_gaps`` gives by name. The others it gives are the contract's gaps of a plan resource or a provider.
PLAN_GAP_KINDS: Final = frozenset(
    {
        "plan_incomplete",
        "plan_not_applyable",
        "deferred_changes",
        "related_copies_omitted",
        SETTINGS_MATCHED_BY_INFERENCE,
        "unresolved_references",
    }
)


def plan_gaps(facts: PlanFacts, index: PlanIndex) -> list[dict[str, Any]]:
    """What the plan itself says is missing from the population, each with the facts behind it."""
    tree = facts.tree
    gaps: list[dict[str, Any]] = []
    if tree["complete"] is not True:
        gaps.append({"kind": "plan_incomplete", "value": reported(tree["complete"])})
    if tree["applyable"] is not True:
        gaps.append({"kind": "plan_not_applyable", "value": reported(tree["applyable"])})
    if tree["deferred_changes"]:
        gaps.append({"kind": "deferred_changes", "count": tree["deferred_changes"]})
    if tree["related_copies_omitted"]:
        gaps.append({"kind": "related_copies_omitted", "count": tree["related_copies_omitted"]})
    if inferred := INFERRED_SETTING_COUNTERS[facts.iac_tool.name](tree["resources"]):
        gaps.append({"kind": SETTINGS_MATCHED_BY_INFERENCE, "count": inferred})
    if tree["unresolved_references"]:
        gaps.append({"kind": "unresolved_references", "count": len(tree["unresolved_references"])})
    for excluded in index.excluded:
        if excluded.reason in IDENTITY_REASONS:
            gaps.append({"kind": excluded.reason, "plan_index": excluded.plan_index})
    gaps.extend(gap.model_dump(mode="json") for gap in index.provider_gaps)
    return gaps


# What a stage that reads no scanner report requires of scanners: nothing.
NO_SCANNER_REQUIREMENTS: ScannerRequirements = ()


def counted(
    compiled: CompiledSet,
    run: StageRun,
    origin: AssertionsOrigin,
    *,
    scanner_requirements: ScannerRequirements,
    excepted_failures: Sequence[ExceptedFailure],
) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    """What every stage counts the same way: assertions, statuses and checks, and the gaps in what ran.

    Several evaluators may judge one assertion about one subject. The stage counts each assertion and subject once,
    by the verdict their evaluations combine into. ``origin`` says who fixed the assertions the stage expects.
    ``scanner_requirements`` are the groups of scanners the run requires: a group none of whose counted scanners
    read the input cancels a pass.
    ``excepted_failures`` are the failed results that the server's exceptions cover at this stage. Returns the
    coverage fields, the gaps, and how many subjects were evaluated.
    """
    events = [AssuranceEvent.model_validate(event) for event in run.events]
    verdicts = stage_verdicts(events, scanner_requirements=scanner_requirements)
    counts = Counter(verdict.status for verdict in verdicts.values())
    # A check an earlier stage postponed counts toward the statuses, but the stage does not owe its assertion.
    # An assertion that found nothing in scope counts as evaluated: it had no check to make.
    owed = {assertion.stem for assertion in compiled.assertions}
    assertions, subjects, per_assertion = evaluated_counts(events, owed, scanner_requirements=scanner_requirements)
    if per_assertion != {key: count for key, count in run.subjects_per_assertion.items() if key in owed}:
        # Each subject is evaluated once per assertion, so the two counts agree unless a subject was given twice.
        raise EvaluatorError(
            f"The {stage_word(run.stage.value)} stage evaluated an assertion about one subject more than once."
        )
    fields = {
        "assertions_required": {
            "value": len(compiled.assertions),
            "origin": origin,
            "required_assertion_digest": required_assertion_digest(compiled),
        },
        "assertions_evaluated": assertions,
        "subjects_per_assertion": dict(sorted(per_assertion.items())),
        "status_counts": {status: counts.get(status, 0) for status in STATUSES},
        # The failed checks a served exception covers in full. They still count as failed above.
        "failed_checks_excepted": excepted_failure_count(
            events, excepted_failures, scanner_requirements=scanner_requirements
        ),
        # Each evaluator's own results, before they combine into the verdicts the statuses above count.
        "evaluator_status_counts": evaluator_status_counts(events),
        "evaluations": len(verdicts),
        "truncated": dict(NOT_TRUNCATED),
        "sampled": NOT_SAMPLED,
        # No stage replaces an input with a placeholder yet, so none is listed.
        "substituted_inputs": [],
    }
    gaps = [
        {"kind": reason, "count": count}
        for reason, count in sorted(
            no_decision_reason_counts(events, scanner_requirements=scanner_requirements).items()
        )
    ]
    # An evaluator that could not decide beside another that did is listed too, so a pass never hides it.
    gaps.extend(
        gap.model_dump(mode="json")
        for gap in evaluator_did_not_decide_gaps(events, scanner_requirements=scanner_requirements)
    )
    return fields, gaps, subjects


def in_order(gaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One stage's ``gaps`` in the order the contract lists them. It refuses any other order."""
    return [gap.model_dump(mode="json") for gap in sorted_coverage_gaps(_GAPS.validate_python(gaps))]


def counts_from_the_gaps(coverage: dict[str, Any]) -> dict[str, int]:
    """The counts that a stage's summary takes from the gaps in its ``coverage``."""
    gaps = Coverage.model_validate(coverage).gaps
    return {
        "checks_postponed": postponed_count(gaps),
        "settings_matched_by_inference": count_of(gaps, SETTINGS_MATCHED_BY_INFERENCE),
    }


def compute_coverage(
    facts: PlanFacts,
    index: PlanIndex,
    compiled: CompiledSet,
    run: StageRun,
    origin: AssertionsOrigin,
    *,
    scanner_requirements: ScannerRequirements,
    excepted_failures: Sequence[ExceptedFailure],
    scanner_results_not_required: int,
) -> dict[str, Any]:
    """The coverage block of a plan-stage record. ``scanner_results_not_required`` counts the checks no scanner decided
    and the run did not need a scanner to decide."""
    fields, gaps, evaluated = counted(
        compiled, run, origin, scanner_requirements=scanner_requirements, excepted_failures=excepted_failures
    )
    not_required = (
        [{"kind": SCANNER_RESULT_NOT_REQUIRED, "count": scanner_results_not_required}]
        if scanner_results_not_required
        else []
    )
    return {
        "subjects_in_scope": {
            "value": len(index.subjects),
            "counted_from": PLAN_SUBJECTS_COUNTED_FROM,
            "source_digest": facts.context_digest,
            "removed_by_plan": len(index.removed),
            "excluded": [excluded.as_dict() for excluded in index.excluded],
        },
        "subjects_evaluated": evaluated,
        **fields,
        "gaps": [*plan_gaps(facts, index), *gaps, *not_required],
    }


def unit_coverage(
    activity: Activity,
    stage: Stage,
    source_digest: str,
    compiled: CompiledSet,
    run: StageRun,
    origin: AssertionsOrigin,
    *,
    excepted_failures: Sequence[ExceptedFailure],
) -> dict[str, Any]:
    """The coverage block of a stage of ``activity`` whose one subject is the unit, named by ``source_digest``.

    At the pre-deploy stage that is the change's digest. At the post-deploy stage it is the deployment's digest.
    ``excepted_failures`` are the failed results the exceptions the server served the stage cover; empty at a stage
    that applies none.
    """
    # Only the plan stage's record has a ``scanners`` block, which is where a reader finds the required scanners.
    fields, gaps, evaluated = counted(
        compiled, run, origin, scanner_requirements=NO_SCANNER_REQUIREMENTS, excepted_failures=excepted_failures
    )
    scope = scope_counted_from(
        activity, stage, {TargetKind(assertion.target.kind) for assertion in compiled.assertions}
    )
    if scope is None:
        raise EvaluatorError(
            f"the installed contract fixes no way to count the subjects of the {stage_word(stage.value)} stage "
            f"of the {activity.name} activity"
        )
    return {
        "subjects_in_scope": {
            "value": 1,
            "counted_from": scope,
            "source_digest": source_digest,
            "removed_by_plan": 0,
            "excluded": [],
        },
        "subjects_evaluated": evaluated,
        **fields,
        "gaps": gaps,
    }
