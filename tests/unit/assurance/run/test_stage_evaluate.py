"""A stage with no assertion of its own to evaluate: when it runs no evaluator, and what its record says."""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.evidence_status import NO_ASSERTION_DETAIL, NO_ASSERTION_REASON
from iltero_schemas.opa import EVALUATOR_MEMORY_BYTES, EVALUATOR_TIMEOUT_SECONDS

from iltero.assurance.bundle.build import EvaluatorBundle
from iltero.assurance.context.builder import PlanEnvelope, RedactedContext, plan_contexts
from iltero.assurance.evaluation.compile import CompiledAssertion, CompiledSet
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import Settling
from iltero.assurance.run.origin import LocalRules
from iltero.assurance.run.stage import EvaluatorSetup, evaluate
from tests.unit.assurance.evaluation.test_runner import BINARY, _only, compiled, envelope, run

__all__ = ["compiled", "envelope", "run"]
SETTLED = "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"
SANDBOX = Sandbox(timeout_seconds=EVALUATOR_TIMEOUT_SECONDS, memory_bytes=EVALUATOR_MEMORY_BYTES)


class BundleRequestedError(Exception):
    """Raised by a rule source when the stage asks it for a bundle, so a test sees the evaluator path was taken."""


@dataclass(frozen=True)
class ServedNothing(LocalRules):
    """Rules a server signed into a bundle that owes no assertion at this stage."""

    def bundle(self, compiled: CompiledSet, binary: OpaBinary, *, work_dir: Path, base: Path) -> EvaluatorBundle:
        raise BundleRequestedError

    def kept_bundle(self) -> bytes | None:
        return b"signed bundle"


@dataclass(frozen=True)
class BuildsHere(LocalRules):
    """The project's own rules, with the bundle step replaced so a test sees whether it is reached."""

    def bundle(self, compiled: CompiledSet, binary: OpaBinary, *, work_dir: Path, base: Path) -> EvaluatorBundle:
        raise BundleRequestedError


class ScannerSaysPass:
    """Scanner results for every assertion; a stage with no assertion has none to attach them to."""

    def events(self, assertion: CompiledAssertion, contexts: list[RedactedContext]) -> list[dict[str, Any]]:
        return [{"assertion": {"id": assertion.id}}]


def _evaluate(
    compiled: CompiledSet,
    envelope: PlanEnvelope,
    run: RunProvenance,
    where: EvaluatorSetup,
    *,
    settling: Settling | None = None,
    extra: ScannerSaysPass | None = None,
) -> tuple[Any, dict[str, Any]]:
    contexts = partial(plan_contexts, envelope=envelope)
    return evaluate(Stage.PLAN, compiled, contexts, run, where, extra=extra, settling=settling)


def _no_rule(compiled: CompiledSet) -> CompiledSet:
    return replace(compiled, assertions=())


def test_a_stage_with_no_rule_runs_no_evaluator_and_says_why(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, tmp_path: Path
) -> None:
    where = EvaluatorSetup(BINARY, SANDBOX, tmp_path, tmp_path, LocalRules())
    result, ran = _evaluate(_no_rule(compiled), envelope, run, where, extra=ScannerSaysPass())
    assert ran == {"evaluator": None, "bundle": None, "reason": NO_ASSERTION_REASON, "detail": NO_ASSERTION_DETAIL}
    # Scanner results attach to an assertion, so with none they record nothing.
    assert result.events == [] and result.subjects_per_assertion == {}


def test_no_rule_is_the_reason_even_when_no_evaluator_is_installed(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, tmp_path: Path
) -> None:
    where = EvaluatorSetup(None, SANDBOX, tmp_path, tmp_path, LocalRules())
    _result, ran = _evaluate(_no_rule(compiled), envelope, run, where)
    assert ran["reason"] == NO_ASSERTION_REASON


def test_a_stage_that_settles_postponed_checks_still_runs_the_evaluator(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, tmp_path: Path
) -> None:
    """The checks an earlier stage postponed are owed here, so the stage has something to evaluate."""
    where = EvaluatorSetup(BINARY, SANDBOX, tmp_path, tmp_path, BuildsHere())
    settling = Settling(_only(compiled, SETTLED).assertions, partial(plan_contexts, envelope=envelope))
    with pytest.raises(BundleRequestedError):
        _evaluate(_no_rule(compiled), envelope, run, where, settling=settling)


def test_a_bundle_the_server_signed_is_still_loaded_when_it_owes_nothing_here(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance, tmp_path: Path
) -> None:
    """The record keeps the served bundle, so it must also name it as the one the stage loaded."""
    where = EvaluatorSetup(BINARY, SANDBOX, tmp_path, tmp_path, ServedNothing())
    with pytest.raises(BundleRequestedError):
        _evaluate(_no_rule(compiled), envelope, run, where)
