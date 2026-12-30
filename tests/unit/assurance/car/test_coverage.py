"""Coverage states every denominator with its basis, counts only what was evaluated, and lists every gap."""

from __future__ import annotations

import copy
from functools import partial

import pytest
from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types import IAC_CHANGE, evaluates_assertion
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import Executor
from iltero_schemas.redaction.common.apply import Redacted, redacted_marker

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.car import coverage as coverage_module
from iltero.assurance.car.coverage import (
    compute_coverage,
    in_order,
    plan_gaps,
    required_assertion_digest,
    unit_coverage,
)
from iltero.assurance.context.builder import PlanEnvelope, plan_contexts, plan_envelope
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun, unevaluated
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import PlanFacts, index_plan, plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.core.exceptions import EvaluatorError
from tests.conftest import STARTER_FILES, TERRAFORM, TERRAFORM_FIXTURES
from tests.golden.iac.refresh import COMMIT, REFERENCE_TIME, RUN, SCOPE, SOURCE, UNIT

NO_EVALUATOR = "no evaluator on this machine"


def _facts(fixture: str) -> PlanFacts:
    outcome = load_plan(TERRAFORM_FIXTURES / f"{fixture}.json")
    return plan_facts(outcome, TERRAFORM, policy_from_config(None), digests=TOOL_RUN_DIGESTS, saved_plan=None)


def _compiled() -> CompiledSet:
    loaded = load_assertions(STARTER_FILES).assertions
    return compile_all(
        [
            item
            for item in loaded
            if Stage.PLAN in item.assertion.stages and evaluates_assertion(IAC_CHANGE.name, item.assertion)
        ],
        (),
        (),
    )


def _run(facts: PlanFacts, compiled: CompiledSet) -> tuple[PlanEnvelope, StageRun]:
    """A real stage run over ``facts``: the one the runner produces when no evaluator is available."""
    envelope = plan_envelope(
        facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=()
    )
    provenance = RunProvenance(
        run_id="run-1",
        unit="root",
        activity=IAC_CHANGE.name,
        source_commit=COMMIT,
        checked_content=facts.digest.checked(),
        executor=Executor(type="human", provider="local", ci_run_id=None),
        observed_at="2026-09-21T12:00:00.000Z",
        served_by=None,
    )
    return envelope, unevaluated(
        Stage.PLAN,
        compiled,
        partial(plan_contexts, envelope=envelope),
        provenance,
        detail=NO_EVALUATOR,
        extra=None,
        settling=None,
    )


def test_a_run_that_evaluated_nothing_says_so_in_every_count() -> None:
    facts, compiled = _facts("plan-create"), _compiled()
    envelope, run = _run(facts, compiled)
    coverage = compute_coverage(
        facts,
        envelope.index,
        compiled,
        run,
        "project_files",
        scanner_requirements=(),
        excepted_failures=(),
        scanner_results_not_required=0,
    )
    assert coverage["subjects_in_scope"] == {
        "value": 20,
        "counted_from": "plan_resource_enumeration",
        "source_digest": facts.context_digest,
        "removed_by_plan": 0,
        "excluded": [],
    }
    assert coverage["assertions_required"] == {
        "value": 12,
        "origin": "project_files",
        "required_assertion_digest": required_assertion_digest(compiled),
    }
    # Nothing evaluated seven of them, each for want of the evaluator. The other five find no subject of theirs in this
    # plan. They had no check to make, so they count as evaluated and leave no gap.
    assert coverage["subjects_evaluated"] == 0 and coverage["assertions_evaluated"] == 5
    assert coverage["status_counts"]["not_evaluated"] == 7 and coverage["status_counts"]["not_applicable"] == 5
    assert coverage["evaluations"] == 12
    assert coverage["gaps"] == [{"kind": "evaluator_unavailable", "count": 7}]
    assert coverage["truncated"] == {"value": False, "limit": None, "reason": None}
    assert coverage["sampled"] is False
    assert list(coverage["subjects_per_assertion"]) == sorted(run.subjects_per_assertion)


def test_an_assertion_with_no_subject_counts_as_evaluated_and_leaves_no_gap() -> None:
    """It had no check to make, so it made all of them. No subject counts as evaluated."""
    facts, compiled = _facts("plan-move"), _compiled()
    envelope, run = _run(facts, compiled)
    coverage = compute_coverage(
        facts,
        envelope.index,
        compiled,
        run,
        "project_files",
        scanner_requirements=(),
        excepted_failures=(),
        scanner_results_not_required=0,
    )
    assert coverage["status_counts"]["not_applicable"] == 12 == coverage["evaluations"]
    assert coverage["subjects_evaluated"] == 0 and coverage["assertions_evaluated"] == 12
    # The plan's resources in scope are all removed by it, so none is a subject no check can reach.
    assert coverage["gaps"] == []


def test_the_required_set_digest_is_over_the_sorted_id_version_digest_triples() -> None:
    compiled = _compiled()
    triples = sorted([a.id, a.version, a.document_digest] for a in compiled.assertions)
    assert required_assertion_digest(compiled) == digest_of(triples)


def test_every_gap_the_plan_reports_is_listed() -> None:
    facts = _facts("plan-shapes")
    tree = dict(facts.tree, complete=False, applyable=None, deferred_changes=2, related_copies_omitted=3)
    tree["unresolved_references"] = [{"address": "aws_x.y"}]
    kept = copy.deepcopy(facts.redacted_plan)
    # What is left out is decided from the plan the stage keeps, so a hidden address there is an identity gap.
    kept["resource_changes"][1]["address"] = redacted_marker("declared_sensitive", "aws_x.y")
    facts = PlanFacts(
        Redacted(tree, facts.observation.report),
        facts.digest,
        None,
        facts.iac_tool,
        Redacted(kept, facts.kept_copy.report),
        facts.resource_categories_digest,
    )
    index = index_plan(facts, frozenset())
    assert plan_gaps(facts, index) == [
        {"kind": "plan_incomplete", "value": False},
        {"kind": "plan_not_applyable", "value": NOT_REPORTED.model_dump(mode="json")},
        {"kind": "deferred_changes", "count": 2},
        {"kind": "related_copies_omitted", "count": 3},
        {"kind": "unresolved_references", "count": 1},
        {"kind": "identity_redacted", "plan_index": 1},
    ]
    # The one terraform_data the plan keeps in scope is deleted by it, so it is no subject no check can reach.
    assert index.provider_gaps == []


def test_a_stage_the_contract_fixes_no_count_for_is_refused_rather_than_guessed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stage the contract gives no way to count its subjects is refused, not counted by a guess."""
    monkeypatch.setattr(coverage_module, "scope_counted_from", lambda activity, stage, kinds: None)
    empty = compile_all([], (), ())
    _, run = _run(_facts("plan-create"), empty)
    with pytest.raises(EvaluatorError, match="fixes no way to count the subjects of the runtime stage"):
        unit_coverage(
            IAC_CHANGE, Stage.RUNTIME, "sha256:" + "0" * 64, empty, run, "project_files", excepted_failures=()
        )


def test_a_stage_s_gaps_are_put_in_the_order_the_contract_lists_them() -> None:
    """The contract refuses any other order, so a stage that lists them as it finds them would write no record."""
    postponed = {"kind": "checked_after_deployment", "count": 1}
    only_a_server = {"kind": "value_only_a_server_supplies", "count": 1}
    kinds = [gap["kind"] for gap in in_order([postponed, only_a_server])]
    assert kinds == ["value_only_a_server_supplies", "checked_after_deployment"]
