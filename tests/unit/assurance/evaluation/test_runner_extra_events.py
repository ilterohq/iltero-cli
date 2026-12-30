"""The runner records results decided elsewhere, such as by a scanner, beside its evaluator's own."""

from __future__ import annotations

from functools import partial
from types import SimpleNamespace
from typing import Any, cast

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event_order import event_order

from iltero.assurance.context.builder import PlanEnvelope, RedactedContext, plan_contexts
from iltero.assurance.context.subjects import named_in
from iltero.assurance.evaluation.compile import CompiledAssertion, CompiledSet
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun, evaluate_stage, in_event_order, listed_order, unevaluated
from iltero.assurance.events.check import check_event, checked_event
from iltero.assurance.iac.run.scanner_events import scanner_provenance_block
from iltero.core.exceptions import EvaluatorError
from tests.unit.assurance.evaluation.test_runner import (
    BINARY,
    BUNDLE,
    DB,
    FULL_ADMIN,
    POLICY,
    FakeEvaluator,
    _only,
    compiled,
    envelope,
    run,
    with_policies,
)

__all__ = ["compiled", "envelope", "run"]
NOT_PUBLIC = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"


class TwoScanners:
    """Two scanners' verdicts for each subject of the assertions named, and nothing for any other.

    Each is a whole event, as the scanner events of a run are, with its own scanner as the evaluator.
    """

    def __init__(self, run: RunProvenance, *decided: str) -> None:
        self.run = run
        self.decided = decided

    def events(self, assertion: CompiledAssertion, contexts: list[RedactedContext]) -> list[dict[str, Any]]:
        if assertion.id not in self.decided:
            return []
        return [self._event(assertion, c.document["subject"], tool) for c in contexts for tool in ("checkov", "trivy")]

    def _event(self, assertion: CompiledAssertion, subject: dict[str, Any], tool: str) -> dict[str, Any]:
        ran = {
            "engine": tool,
            "version": "1.0.0",
            "rule_ids": ["CHECK_1"],
            "subject_match": "exact_address",
            "result_addresses": [],
            "unknown_paths": [],
            "failed_rule_ids": [],
            "undecided_rule_ids": [],
            "local_exception": None,
        }
        return check_event(
            {
                "assertion": {"id": assertion.id, "version": assertion.version, "digest": assertion.document_digest},
                "subject": subject,
                "evaluation": {
                    "activity": self.run.activity,
                    "stage": "plan",
                    "status": "pass",
                    "status_reason": None,
                    "status_detail": None,
                    "policy_reason": None,
                    "observations": None,
                },
                "provenance": scanner_provenance_block(
                    self.run,
                    assertion,
                    evaluator=ran,
                    checks_digest="sha256:" + "0" * 64,
                    report_digest="sha256:" + "1" * 64,
                ),
                "observed_at": self.run.observed_at,
            }
        )


def _evaluated(compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, extra: TwoScanners) -> StageRun:
    contexts = partial(plan_contexts, envelope=envelope)
    return evaluate_stage(
        Stage.PLAN, compiled, BUNDLE, BINARY, FakeEvaluator({}, {}), contexts, run, extra=extra, settling=None
    )


def test_an_assertion_only_scanners_decide_takes_their_verdicts_instead_of_no_report(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    result = _evaluated(_only(compiled, FULL_ADMIN), with_policies(envelope, POLICY), run, TwoScanners(run, FULL_ADMIN))
    assert result.status_counts == {"pass": 2} and result.extra_events == 1
    assert [named_in(event["subject"]) for event in result.events] == [POLICY, POLICY]


def test_an_assertion_with_a_condition_gets_the_scanners_verdicts_beside_its_own(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    result = _evaluated(_only(compiled, NOT_PUBLIC), envelope, run, TwoScanners(run, NOT_PUBLIC))
    assert result.status_counts == {"pass": 3} and result.extra_events == 2
    # The stage lists them in the contract's order, whichever decided them.
    assert [event["provenance"]["evaluator"]["engine"] for event in result.events] == ["checkov", "opa", "trivy"]
    assert {named_in(event["subject"]) for event in result.events} == {DB}
    assert [event["evaluation"]["status"] for event in result.events] == ["pass"] * 3


def test_the_order_a_stage_lists_events_in_is_the_contract_s(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    result = _evaluated(_only(compiled, NOT_PUBLIC), envelope, run, TwoScanners(run, NOT_PUBLIC))
    assert len(result.events) == 3
    assert [listed_order(event) for event in result.events] == [
        event_order(checked_event(event)) for event in result.events
    ]
    assert result.events == sorted(result.events, key=lambda event: event_order(checked_event(event)))


def test_without_an_evaluator_the_scanners_verdicts_are_still_recorded(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    """A scanner's verdict needs no evaluator, so a stage with none still keeps it."""
    contexts = partial(plan_contexts, envelope=envelope)
    only = _only(compiled, NOT_PUBLIC)
    result = unevaluated(
        Stage.PLAN, only, contexts, run, detail="no evaluator", extra=TwoScanners(run, NOT_PUBLIC), settling=None
    )
    assert result.status_counts == {"not_evaluated": 1, "pass": 2}
    assert len(result.events) == result.expected_events == 3


def test_an_assertion_nothing_else_decided_is_left_to_the_runner(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    result = _evaluated(_only(compiled, FULL_ADMIN), with_policies(envelope, POLICY), run, TwoScanners(run))
    assert result.extra_events == 0
    assert [event["evaluation"]["status_reason"] for event in result.events] == ["no_scanner_report"]


class AboutNothing:
    """A source that gives an event even when the assertion has no subject, which it may not."""

    def events(self, assertion: CompiledAssertion, contexts: list[RedactedContext]) -> list[dict[str, Any]]:
        return [{"assertion": {"id": assertion.id}, "subject": None, "evaluation": {"status": "pass"}}]


def test_results_decided_elsewhere_for_an_assertion_with_no_subject_are_refused(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    """Such events cannot be about any subject the assertion targets, with or without an evaluator."""
    only = _only(compiled, FULL_ADMIN)
    contexts = partial(plan_contexts, envelope=envelope)
    with pytest.raises(EvaluatorError, match="name a subject that the assertion does not target"):
        evaluate_stage(
            Stage.PLAN, only, BUNDLE, BINARY, FakeEvaluator({}, {}), contexts, run, extra=AboutNothing(), settling=None
        )
    with pytest.raises(EvaluatorError, match="name a subject that the assertion does not target"):
        unevaluated(Stage.PLAN, only, contexts, run, detail="no evaluator", extra=AboutNothing(), settling=None)


def test_the_inputs_of_a_stage_are_kept_in_the_order_of_the_events_about_them() -> None:
    """An input stands where the events of its assertion stand: by assertion, then by its subject's key."""

    def rule(name: str) -> Any:
        return SimpleNamespace(id=name, version="1.0.0", document_digest="sha256:" + name * 64)

    def context(key: str) -> RedactedContext:
        return RedactedContext(cast(Any, None), {"subject": {"key": key}}, "sha256:" + key * 64)

    built = [(rule("b"), context("2")), (rule("b"), context("1")), (rule("a"), context("3"))]
    kept = in_event_order(cast(Any, built))
    assert [each.document["subject"]["key"] for each in kept] == ["3", "1", "2"]
