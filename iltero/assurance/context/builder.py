"""Build the context one evaluation runs against: one document per assertion and subject.

A context is a projection, not a dossier: it carries exactly the parts the
stage's profile provides and nothing else — no evaluator version, no bundle
digest, no provenance. The runner computes ``input_digest`` over the exact
document, so what leaves here is what the record cites. The parts every
context of a run shares (the run, the scope, the source, the plan's table
of contents) are built and checked once, when the run's envelope is made;
each context then adds the assertion, the subject and the subject's
resource, as its own copy. Every document is checked against the shared
contract before it is handed out: a part missing or a part outside the
profile is a defect here, never something the evaluator sees.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Protocol

from iltero_schemas.ast.nodes import Target
from iltero_schemas.canonical import CanonicalizationError, digest_of
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.context import KIND as CONTEXT_KIND
from iltero_schemas.models.common.context import MAX_INPUT_BYTES, AssuranceContext
from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.fields import Identifier, Timestamp
from iltero_schemas.models.common.reference_time import ReferenceTime
from pydantic import TypeAdapter, ValidationError

from iltero.assurance.context.canonical_form import NO_CANONICAL_FORM
from iltero.assurance.context.not_reported import reported
from iltero.assurance.context.subjects import SubjectRef, resource_identity, subject_block, subject_ref
from iltero.assurance.iac.context.plan import (
    PlanEntry,
    PlanIndex,
    PlanView,
    TargetedRule,
    index_plan,
    named_types_of,
    resource_block,
)
from iltero.assurance.iac.readings import PlanDigest
from iltero.core.exceptions import EvaluatorError, InvalidInputError, UsageError, contract_problems
from iltero.core.validation import validate_unit_name

_IDENTIFIER = TypeAdapter(Identifier)
_TIMESTAMP = TypeAdapter(Timestamp)
# How the contract words its refusal of an input over its size limit.
_TOO_LARGE = f"an evaluation input is at most {MAX_INPUT_BYTES} bytes"


@dataclass(frozen=True)
class EvaluationRun:
    """One stage run. Every evaluation in it shares its id, the activity it records, and one time from the runner's
    clock."""

    id: str
    activity: ActivityName
    timestamp: str


@dataclass(frozen=True)
class RedactedContext:
    """One evaluation input, already redacted, with the digest the record cites for it.

    The document is this context's own copy; nothing else holds a reference
    to any part of it, so the digest stays true to the bytes.
    """

    subject: SubjectRef
    document: dict[str, Any]
    digest: str


@dataclass(frozen=True)
class PlanEnvelope:
    """Everything the contexts of one plan-stage run share, built once and already checked."""

    run: EvaluationRun
    unit: str
    facts: PlanView
    index: PlanIndex
    common: dict[str, Any]

    @property
    def change_digest(self) -> str:
        """The digest of the unit's change: the digest over the unit's own plan in the run's environment."""
        digest: str = self.common["change"]["digest"]
        return digest


def _as_json(model: ReferenceTime | OrganizationScope | Source) -> dict[str, Any]:
    """The part as the contract writes it: every field present, and null when it has no value."""
    return model.model_dump(mode="json", by_alias=True)


def _checked(value: str, adapter: TypeAdapter[str], field: str) -> str:
    try:
        return adapter.validate_python(value)
    except ValidationError as exc:
        raise UsageError(f"{field}: {exc.errors(include_url=False, include_input=False)[0]['msg']}") from None


def plan_envelope(
    facts: PlanView,
    *,
    run: EvaluationRun,
    reference_time: ReferenceTime,
    scope: OrganizationScope,
    source: Source,
    unit: str,
    rules: Iterable[TargetedRule],
) -> PlanEnvelope:
    """Index the plan and gather the shared parts once; a run value the contract refuses is a usage error.

    ``rules`` are the rules the stage runs. A resource of a type one of them names stays in scope.
    """
    _checked(run.id, _IDENTIFIER, "run id")
    _checked(run.timestamp, _TIMESTAMP, "run timestamp")
    validate_unit_name(unit, field="unit")
    index = index_plan(facts, named_types_of(facts.iac_tool.name, rules))
    plan = facts.tree
    digest = facts.digests()
    environment = scope.environment.name if scope.environment is not None else None
    plan_digest = PlanDigest(digest["digest"], digest["digest_version"], facts.iac_tool.name)
    common = {
        "organization_scope": _as_json(scope),
        "reference_time": _as_json(reference_time),
        "source": _as_json(source),
        "change": {
            "digest": plan_digest.change_digest(unit, environment),
            "resources": [entry.index_entry() for entry in index.changed],
        },
        "plan": {
            "tool": facts.iac_tool.name,
            "format_version": plan["format_version"],
            "tool_version": reported(plan["tool_version"]),
            **digest,
            "source_commit": source.commit.sha,
            "resource_categories_digest": facts.resource_categories_digest,
            "complete": reported(plan["complete"]),
            "applyable": reported(plan["applyable"]),
            "resources": [entry.index_entry() for entry in index.entries],
        },
    }
    return PlanEnvelope(run, unit, facts, index, common)


def contract_context(
    ref: SubjectRef, document: dict[str, Any], assertion_id: str, subject_name: str
) -> RedactedContext:
    """The input as the contract writes it: every field present, null when it has no value.

    A field left out reads differently from a field written as null, so each input is the contract's own dump of
    what was built. That dump is a new copy, so the digest stays true to the bytes. A document the contract
    refuses is an ``EvaluatorError``, or an ``InvalidInputError`` for one that is too large or holds a number with no
    exact form.
    """
    try:
        context = AssuranceContext.model_validate(document)
    except ValidationError as exc:
        _refuse_what_the_input_holds(exc, assertion_id, subject_name)
        raise EvaluatorError(
            f"The evaluation input the CLI built for {assertion_id} about {subject_name} breaks iltero-schemas rules: "
            f"{contract_problems(exc)}"
        ) from None
    written = context.model_dump(mode="json", by_alias=True)
    return RedactedContext(ref, written, digest_of(written))


def _refuse_what_the_input_holds(exc: ValidationError, assertion_id: str, subject_name: str) -> None:
    """Raise ``InvalidInputError`` when the contract refused the input for its size or for a number it holds. Both come
    from what the pipeline gave, not from how the CLI built the input."""
    causes = [error.get("ctx", {}).get("error") for error in exc.errors(include_url=False)]
    named = f"The evaluation input of {assertion_id} about {subject_name}"
    if any(isinstance(cause, CanonicalizationError) for cause in causes):
        raise InvalidInputError(f"{named} {NO_CANONICAL_FORM}.") from None
    if any(str(cause).startswith(_TOO_LARGE) for cause in causes):
        raise InvalidInputError(f"{named} is larger than {MAX_INPUT_BYTES} bytes.") from None


class Rule(Protocol):
    """What choosing an assertion's subjects needs to know about it, however the rule was written.

    A rule compiled from the assertion language and one written by hand in
    Rego answer to the same four questions — which rule, which version, which
    stages, about what — and nothing here needs more than that. Stating it as a
    shape rather than a class keeps one path through targeting for both.
    """

    @property
    def id(self) -> str: ...

    @property
    def version(self) -> str: ...

    @property
    def stages(self) -> tuple[Stage, ...]: ...

    @property
    def target(self) -> Target: ...


def targets(assertion: Rule, entry: PlanEntry, tool: str) -> bool:
    """Whether ``assertion`` is about this resource, which ``tool`` read.

    One of the target's selectors must name the same tool and provider, and the resource's type among its types.
    """
    return any(
        selector.tool == tool and selector.provider == entry.provider and entry.type in selector.resource_types
        for selector in assertion.target.selectors
    )


def plan_contexts(assertion: Rule, envelope: PlanEnvelope) -> list[RedactedContext]:
    """One context per subject the assertion targets, in plan order; none when no subject matches."""
    if Stage.PLAN not in assertion.stages or assertion.target.kind is not TargetKind.RESOURCE:
        raise ValueError(f"{assertion.id} is not a plan-stage resource assertion")
    evaluation = {
        "id": envelope.run.id,
        "activity": envelope.run.activity,
        "stage": Stage.PLAN.value,
        "timestamp": envelope.run.timestamp,
        "assertion": {"id": assertion.id, "version": assertion.version},
    }
    scheme = envelope.facts.iac_tool.subject_scheme
    contexts: list[RedactedContext] = []
    for entry in envelope.index.subjects:
        if not targets(assertion, entry, envelope.facts.iac_tool.name):
            continue
        identities = [resource_identity(scheme, entry.id, unit=envelope.unit)]
        ref = subject_ref(TargetKind.RESOURCE, identities)
        document = {
            "apiVersion": API_VERSION,
            "kind": CONTEXT_KIND,
            "evaluation": evaluation,
            **envelope.common,
            "subject": subject_block(ref, identities),
            "resource": resource_block(envelope.facts, entry),
        }
        contexts.append(contract_context(ref, document, assertion.id, entry.id))
    return contexts
