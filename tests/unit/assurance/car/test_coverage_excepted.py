"""A stage's count of the failed checks a served exception covers in full."""

from __future__ import annotations

from functools import partial
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.served_exceptions import ExceptedFailure
from iltero_schemas.models.iac.resource_exceptions import ExceptedResourceFailure

from iltero.assurance.car.coverage import counted
from iltero.assurance.context.builder import PlanEnvelope, plan_contexts
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun, evaluate_stage
from tests.unit.assurance.evaluation.test_runner import (
    BINARY,
    BUNDLE,
    FakeEvaluator,
    _only,
    _result,
    compiled,
    envelope,
    run,
)

__all__ = ["compiled", "envelope", "run"]
FAILED = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"


def _failing(compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance) -> tuple[CompiledSet, StageRun]:
    """A stage run where the one assertion fails for every resource it checks."""
    only = _only(compiled, FAILED)
    contexts = partial(plan_contexts, envelope=envelope)

    class Failing(FakeEvaluator):
        def evaluate(self, bundle: Any, bundle_digest: str, assertion_id: str, given: Any) -> Any:
            self.script[assertion_id] = [_result(_address(context["subject"]), "fail") for context in given]
            return super().evaluate(bundle, bundle_digest, assertion_id, given)

    stage_run = evaluate_stage(
        Stage.PLAN, only, BUNDLE, BINARY, Failing({}, {}), contexts, run, extra=None, settling=None
    )
    return only, stage_run


def _address(subject: dict[str, Any]) -> str:
    return str(next(each["value"] for each in subject["identities"] if each["scheme"] == "terraform_address"))


def _excepted(stage_run: StageRun, *, engine: str = "opa") -> list[ExceptedFailure]:
    """An excepted failure for every failed result of ``stage_run``, as given by ``engine``."""
    return [
        ExceptedResourceFailure.model_validate(
            {
                "kind": "resources",
                "assertion": event["assertion"],
                "resource": event["subject"]["identities"][0],
                "engine": engine,
                "exception_id": f"exc_{index:04d}",
            }
        )
        for index, event in enumerate(stage_run.events)
        if event["evaluation"]["status"] == "fail"
    ]


def _counted(compiled: CompiledSet, stage_run: StageRun, excepted: list[ExceptedFailure]) -> dict[str, Any]:
    fields, _gaps, _evaluated = counted(
        compiled, stage_run, "server_pinned", scanner_requirements=(), excepted_failures=excepted
    )
    return fields


def test_every_failed_check_a_served_exception_covers_is_counted_as_excepted(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    only, stage_run = _failing(compiled, envelope, run)
    fields = _counted(only, stage_run, _excepted(stage_run))
    assert fields["status_counts"]["fail"] > 0
    assert fields["failed_checks_excepted"] == fields["status_counts"]["fail"]


def test_a_failed_check_no_exception_covers_is_not_counted(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    only, stage_run = _failing(compiled, envelope, run)
    excepted = _excepted(stage_run)
    fields = _counted(only, stage_run, excepted[1:])
    assert fields["failed_checks_excepted"] == fields["status_counts"]["fail"] - 1


def test_an_exception_listed_for_another_evaluator_covers_nothing(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    only, stage_run = _failing(compiled, envelope, run)
    fields = _counted(only, stage_run, _excepted(stage_run, engine="checkov"))
    assert fields["failed_checks_excepted"] == 0


def test_a_stage_given_no_excepted_failures_counts_none(
    compiled: CompiledSet, envelope: PlanEnvelope, run: RunProvenance
) -> None:
    only, stage_run = _failing(compiled, envelope, run)
    assert _counted(only, stage_run, [])["failed_checks_excepted"] == 0
