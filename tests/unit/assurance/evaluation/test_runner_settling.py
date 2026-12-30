"""The runner evaluates again the checks an earlier stage postponed, after the stage's own checks."""

from __future__ import annotations

from functools import partial
from pathlib import Path

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_TIMEOUT_SECONDS

from iltero.assurance.car.coverage import counted
from iltero.assurance.context.builder import PlanEnvelope, plan_contexts
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import Settling, evaluate_stage
from iltero.assurance.run.origin import LocalRules
from iltero.assurance.run.stage import EvaluatorSetup, evaluate
from tests.unit.assurance.evaluation.test_runner import BINARY, BUNDLE, FakeEvaluator, _only, compiled, envelope, run

__all__ = ["compiled", "envelope", "run"]
OWN = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
SETTLED = "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"


def _settling(compiled: CompiledSet, envelope: PlanEnvelope) -> Settling:
    return Settling(_only(compiled, SETTLED).assertions, partial(plan_contexts, envelope=envelope))


def test_settled_checks_come_after_the_stage_s_own_and_count_as_events_from_elsewhere(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    result = evaluate_stage(
        Stage.PLAN,
        _only(compiled, OWN),
        BUNDLE,
        BINARY,
        FakeEvaluator({}, {}),
        partial(plan_contexts, envelope=envelope),
        run,
        extra=None,
        settling=_settling(compiled, envelope),
    )
    ids = [event["assertion"]["id"] for event in result.events]
    assert ids[0] == OWN and ids[-1] == SETTLED and ids.index(SETTLED) > ids.index(OWN)
    # The stage does not owe the settled assertion, so it keeps no subject count for it.
    assert set(result.subjects_per_assertion) == {f"{OWN}@1.0.0"}
    assert result.extra_events == ids.count(SETTLED)


def test_the_stage_counts_settled_checks_as_results_but_not_as_assertions_it_evaluated(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    result = evaluate_stage(
        Stage.PLAN,
        _only(compiled, OWN),
        BUNDLE,
        BINARY,
        FakeEvaluator({}, {}),
        partial(plan_contexts, envelope=envelope),
        run,
        extra=None,
        settling=_settling(compiled, envelope),
    )
    fields, _gaps, _evaluated = counted(
        _only(compiled, OWN), result, "project_files", scanner_requirements=(), excepted_failures=()
    )
    assert fields["assertions_evaluated"] == 1
    assert fields["evaluations"] == len({(e["assertion"]["id"], e["subject"]["key"]) for e in result.events})


def test_without_an_evaluator_each_settling_check_is_recorded_as_not_evaluated(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, tmp_path: Path
) -> None:
    where = EvaluatorSetup(
        None,
        Sandbox(timeout_seconds=EVALUATOR_TIMEOUT_SECONDS, memory_bytes=EVALUATOR_MEMORY_BYTES),
        tmp_path,
        tmp_path,
        LocalRules(),
    )
    result, ran = evaluate(
        Stage.PLAN,
        _only(compiled, OWN),
        partial(plan_contexts, envelope=envelope),
        run,
        where,
        extra=None,
        settling=_settling(compiled, envelope),
    )
    settled = [event for event in result.events if event["assertion"]["id"] == SETTLED]
    assert ran["evaluator"] is None and settled
    assert {(e["evaluation"]["status"], e["evaluation"]["status_reason"]) for e in settled} == {
        ("not_evaluated", "evaluator_unavailable")
    }
    assert all(event["provenance"]["evaluator"] is None for event in settled)
    # The stage does not owe the settled assertion, so its events count as events from elsewhere.
    assert set(result.subjects_per_assertion) == {f"{OWN}@1.0.0"}
    assert result.extra_events == len(settled)
