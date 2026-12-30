"""What every event of one run says about where it came from.

The command that runs an evaluation knows things the runner does not: the
run's id and how it was issued, the unit, the commit, who is executing and
whether a CI context was verified. It hands them over once, as a value; the
runner adds, per assertion, what it learned from the compiler, the bundle
and the evaluator. Nothing here is taken from a policy answer, and nothing
is claimed that was not verified: a contract package with no installed
metadata cannot be named, so a run under one is refused.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iltero_schemas.distribution import ContractIdentity
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.checked_content import CheckedContent
from iltero_schemas.models.common.event import Executor, ServedBy

from iltero.assurance.bundle.build import EvaluatorBundle
from iltero.assurance.evaluation.compile import CompiledAssertion, CompiledSet
from iltero.assurance.evaluation.opa_binary import OpaBinary

EVALUATOR_ENGINE = "opa"


@dataclass(frozen=True)
class RunProvenance:
    """What the command running the stage knows about the run, given to the runner once."""

    run_id: str
    unit: str
    # The activity the run records, which every event names.
    activity: ActivityName
    source_commit: str
    # What the run's checks read: the plan of an IaC change, the image a build pushed, or the deployed resources a
    # runtime check read.
    checked_content: CheckedContent
    executor: Executor
    # The run's timestamp, by the runner's clock; every event of the run carries it.
    observed_at: str
    # Who served the parts the stage read. Only a pre-deploy stage reads such parts; every other stage has ``None``.
    served_by: ServedBy | None


def compiler_block(compiled: CompiledSet) -> dict[str, Any]:
    """The ``compiler`` part: the compiler's version and the contract package as installed."""
    contract: ContractIdentity = compiled.contract
    return {
        "version": compiled.compiler_version,
        "contract_version": contract.version,
        "contract_digest": contract.digest,
        "install": contract.install,
    }


def provenance_block(
    run: RunProvenance,
    compiled: CompiledSet,
    assertion: CompiledAssertion,
    bundle: EvaluatorBundle | None,
    binary: OpaBinary | None,
    limits: dict[str, Any] | None,
    input_digest: str | None,
) -> dict[str, Any]:
    """The ``provenance`` part of one event; no bundle and no binary when no evaluator was available."""
    evaluator = (
        None
        if binary is None
        else {
            "engine": EVALUATOR_ENGINE,
            "version": binary.version,
            "digest": binary.digest,
            "limits": limits,
        }
    )
    return {
        "run": {"id": run.run_id, "unit": run.unit},
        "source_commit": run.source_commit,
        "checked_content": run.checked_content.model_dump(mode="json"),
        "input_digest": input_digest,
        "evaluator": evaluator,
        "bundle": None if bundle is None else bundle.reference(),
        # Set only where a scanner's results decided the evaluation. This CLI ran the evaluator itself.
        "scanner_checks": None,
        "assertion_source": assertion.assertion_source,
        "assertion_source_digest": assertion.source_digest,
        # A rule nobody compiled names no module and no compiler: there is nothing
        # a reader could compare a fresh compilation against.
        "compiled_digest": assertion.compiled_digest,
        "compiler": compiler_block(compiled) if assertion.compiled_digest is not None else None,
        "executor": run.executor.model_dump(mode="json"),
        "served_by": run.served_by,
    }
