"""Run every assertion of a stage over its subjects and turn each answer into an event.

Nothing is dropped. Each assertion gets one event per subject it targets;
an assertion that targets nothing gets one event saying so. A policy
answer becomes a verdict with the reason the runner reads from it; an
answer outside the contract, or a process that timed out, ran out of
memory, printed too much or crashed, becomes an ``error`` event for every
input it covered, named by what happened. Statuses a policy may not emit
never come from a policy, and a policy's answer is accepted only for the
subject it was asked about. Every event is checked against the shared
contract before it is returned, and the counts are checked against the
events: one per targeted subject, one per assertion with none, and every
result something else decided (``ExtraEvents``).

A stage lists its events in the order the contract fixes: by assertion id,
version and document digest, then subject key, then the name of the evaluator.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol

from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.evaluation_fields import evaluation_fields
from iltero_schemas.models.common.event_reasons import DETAIL_MAX_LENGTH, NO_ENGINE
from iltero_schemas.opa import EvaluatorFailure

from iltero.assurance.bundle.build import EvaluatorBundle
from iltero.assurance.context.builder import RedactedContext
from iltero.assurance.evaluation.compile import CompiledAssertion, CompiledSet
from iltero.assurance.evaluation.evaluator import Answer, Evaluation
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.assurance.evaluation.provenance import RunProvenance, provenance_block
from iltero.assurance.events.check import check_event
from iltero.core.exceptions import EvaluatorError
from iltero.core.subprocess import TRUNCATED_MARK, sanitize_tool_output

NO_SUBJECT = "no_subject_in_scope"
NOT_SUPPLIED = "evaluator_unavailable"
# An assertion only scanners decide, when no scanner report the stage was given has checks bound to it.
NO_SCANNER_REPORT = "no_scanner_report"
# The detail's cap leaves room for the mark that says it was cut.
_DETAIL_CAP = DETAIL_MAX_LENGTH - len(TRUNCATED_MARK)
_WRONG_SUBJECT = "the answer names a subject other than the one asked"
_UNLISTED_REASON = "the answer's unknown reason is not in the contract"


class Evaluator(Protocol):
    """What the runner needs from an evaluator."""

    def evaluate(self, bundle: Path, bundle_digest: str, assertion_id: str, contexts: Sequence[Any]) -> Evaluation: ...

    def configured_limits(self) -> dict[str, Any]: ...


@dataclass(frozen=True)
class StageRun:
    """Every event of the stage, in the order a record lists them, with the counts a record reports."""

    stage: Stage
    events: list[dict[str, Any]]
    status_counts: Counter[str]
    # Per assertion (as ``<id>@<version>``): how many subjects it targeted; 0 gives one not_applicable event.
    subjects_per_assertion: dict[str, int]
    # Every input that was built, in the order of the events about them, for the record to retain.
    contexts: list[RedactedContext]
    # How many events came from elsewhere than this run's evaluator, beyond one per subject (``ExtraEvents``).
    extra_events: int

    @property
    def expected_events(self) -> int:
        """The sum the counts must add up to: one event per targeted subject, one when none was targeted, and the
        events that came from elsewhere."""
        return sum(max(1, count) for count in self.subjects_per_assertion.values()) + self.extra_events


# The inputs of one assertion at a stage: one redacted context per subject it targets, in the stage's order.
ContextsOf = Callable[[CompiledAssertion], list[RedactedContext]]


@dataclass(frozen=True)
class Settling:
    """Checks an earlier stage postponed, which this stage evaluates again over inputs of their own.

    They are the earlier stage's assertions, not this stage's, so this stage does not owe them. Their events are
    counted as events from elsewhere, and no subject count is kept for them.
    """

    assertions: tuple[CompiledAssertion, ...]
    contexts_of: ContextsOf

    def with_owed(self, owed: CompiledSet) -> CompiledSet:
        """The set the evaluator takes its modules from: the stage's own assertions and the ones it settles."""
        return replace(owed, assertions=(*owed.assertions, *self.assertions))


class ExtraEvents(Protocol):
    """The events of an assertion that something other than this run's evaluator decided, such as a scanner.

    The runner knows nothing of what decided them. An assertion that only
    such results decide gets these events instead of being left not
    evaluated. An assertion with a condition of its own gets them as well as
    its evaluator's.

    The events are about the subjects of ``contexts`` and nothing else. So an
    assertion with no subject gets none, and the runner refuses any it is given.
    """

    def events(self, assertion: CompiledAssertion, contexts: list[RedactedContext]) -> list[dict[str, Any]]:
        """The events about ``contexts``' subjects. An empty list when nothing else decided ``assertion``."""
        ...


def runner_status(stage: Stage, status: str, reason: str, detail: str | None) -> dict[str, Any]:
    """A verdict the runner sets from its own observation; the detail is bounded here, whatever produced it."""
    return {
        "stage": stage.value,
        "status": status,
        "status_reason": reason,
        "status_detail": None if detail is None else sanitize_tool_output(detail, cap=_DETAIL_CAP),
        "policy_reason": None,
        "observations": None,
    }


def _detail_of(answer: Answer, status: str, context: RedactedContext) -> str | None:
    """The runner's own words for an error: what the evaluator reported, or why an answer was not taken.

    The subject is judged first, as the contract does, then the reason an unknown answer gives.
    """
    if isinstance(answer, EvaluatorFailure):
        return answer.detail
    if status != "error":
        return None
    subject = answer.subject
    if (
        subject is None
        or subject.get("kind") != context.subject.kind.value
        or subject.get("key") != context.subject.key
    ):
        return _WRONG_SUBJECT
    return _UNLISTED_REASON


def _verdict(stage: Stage, answer: Answer, context: RedactedContext) -> dict[str, Any]:
    """The ``evaluation`` part of an event, from one answer about one context.

    The contract turns the answer into the status, its reason and what the policy said. Only the words about a failure
    are the runner's own.
    """
    fields = evaluation_fields(answer, context.subject.kind.value, context.subject.key)
    detail = _detail_of(answer, fields.status, context)
    return {
        "stage": stage.value,
        "status": fields.status,
        "status_reason": fields.status_reason,
        "status_detail": None if detail is None else sanitize_tool_output(detail, cap=_DETAIL_CAP),
        "policy_reason": fields.policy_reason,
        "observations": fields.observations,
    }


@dataclass(frozen=True)
class RunInputs:
    """What every event of the run is built from besides its own verdict."""

    compiled: CompiledSet
    bundle: EvaluatorBundle | None
    binary: OpaBinary | None
    run: RunProvenance

    def event(
        self,
        assertion: CompiledAssertion,
        subject: dict[str, Any],
        verdict: dict[str, Any],
        limits: dict[str, Any] | None,
        input_digest: str | None,
    ) -> dict[str, Any]:
        return check_event(
            {
                "assertion": {
                    "id": assertion.id,
                    "version": assertion.version,
                    "digest": assertion.document_digest,
                },
                "subject": subject,
                "evaluation": {"activity": self.run.activity, **verdict},
                "provenance": provenance_block(
                    self.run, self.compiled, assertion, self.bundle, self.binary, limits, input_digest
                ),
                "observed_at": self.run.observed_at,
            }
        )


def no_subject(kind: TargetKind) -> dict[str, Any]:
    """The subject of an event for an assertion that targeted nothing."""
    return {"kind": kind.value, "key": None, "identities": []}


def ordered_for_stage(compiled: CompiledSet, stage: Stage) -> list[CompiledAssertion]:
    ordered = sorted(compiled.assertions, key=lambda c: (c.id, c.version))
    for rule in ordered:
        if stage not in rule.stages:
            at = ", ".join(each.value for each in rule.stages)
            raise EvaluatorError(f"{rule.id} is evaluated at {at}, but this run evaluates the {stage.value} stage.")
    return ordered


def listed_order(event: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Where ``event`` comes among its stage's events in a record. It is the order the contract fixes: the assertion's
    id, version and document digest, the subject's key (none sorts first) and the name of the evaluator that ran."""
    assertion = event["assertion"]
    evaluator = event["provenance"]["evaluator"]
    return (
        assertion["id"],
        assertion["version"],
        assertion["digest"],
        event["subject"]["key"] or "",
        NO_ENGINE if evaluator is None else evaluator["engine"],
    )


def in_event_order(retained: list[tuple[CompiledAssertion, RedactedContext]]) -> list[RedactedContext]:
    """The inputs of a stage in the order of the events about them, which is the order a record lists their files in.

    The events are sorted by assertion id, version and document digest, then subject key, so the inputs are sorted by
    the same fields of the assertion and subject they belong to. The sort is stable, so two inputs of one assertion and
    one subject keep the order they were built in.
    """
    return [
        context
        for _, context in sorted(
            retained,
            key=lambda item: (
                item[0].id,
                item[0].version,
                item[0].document_digest,
                item[1].document["subject"]["key"] or "",
            ),
        )
    ]


def checked_run(
    stage: Stage,
    events: list[dict[str, Any]],
    counts: Counter[str],
    per: dict[str, int],
    contexts: list[tuple[CompiledAssertion, RedactedContext]],
    extra_events: int,
) -> StageRun:
    ordered = sorted(events, key=listed_order)
    result = StageRun(stage, ordered, counts, per, in_event_order(contexts), extra_events)
    if not len(events) == sum(counts.values()) == result.expected_events:
        raise EvaluatorError("The run's events and counts disagree, so the CLI wrote nothing.")
    return result


def _added(assertion: CompiledAssertion, contexts: list[RedactedContext], others: list[dict[str, Any]]) -> int:
    """How many of ``others`` go beyond the one event per subject the runner already counts for ``assertion``.

    For an assertion only scanners decide, ``others`` replace the runner's own events, one per subject. When
    nothing else decided it, the runner writes its own events and nothing is added. Events for an assertion with
    no subject are refused, because they cannot be about any subject it targets.
    """
    if others and not contexts:
        raise EvaluatorError(
            f"{assertion.id}: Results from outside the evaluator name a subject that the assertion does not target."
        )
    if assertion.observed_by_scanners and others:
        return len(others) - len(contexts)
    return len(others)


def _observed_only(
    stage: Stage, inputs: RunInputs, assertion: CompiledAssertion, contexts: list[RedactedContext]
) -> list[dict[str, Any]]:
    """The events of an assertion only scanners decide, before any scanner's results are read.

    No evaluator runs it, so its events name none. Each subject in scope is not evaluated, because no scanner
    report decided it. With no subject in scope, the assertion is not applicable.
    """
    unrun = replace(inputs, bundle=None, binary=None)
    if not contexts:
        not_applicable = runner_status(stage, "not_applicable", NO_SUBJECT, None)
        return [unrun.event(assertion, no_subject(assertion.target.kind), not_applicable, None, None)]
    verdict = runner_status(stage, "not_evaluated", NO_SCANNER_REPORT, None)
    return [unrun.event(assertion, c.document["subject"], verdict, None, c.digest) for c in contexts]


def _counted(events: list[dict[str, Any]]) -> Counter[str]:
    return Counter(event["evaluation"]["status"] for event in events)


def unevaluated(
    stage: Stage,
    compiled: CompiledSet,
    contexts_of: ContextsOf,
    run: RunProvenance,
    *,
    detail: str,
    extra: ExtraEvents | None,
    settling: Settling | None,
) -> StageRun:
    """The events of a stage that had no evaluator: every check owed is recorded as not evaluated, and why.

    Results decided elsewhere (``extra``) need no evaluator, so they are recorded as they came. The checks an earlier
    stage postponed (``settling``) are recorded as not evaluated too, after the stage's own.
    """
    inputs = RunInputs(compiled, None, None, run)
    events: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    per_assertion: dict[str, int] = {}
    retained: list[tuple[CompiledAssertion, RedactedContext]] = []
    added = 0
    for assertion in ordered_for_stage(compiled, stage):
        contexts = contexts_of(assertion)
        retained.extend((assertion, context) for context in contexts)
        per_assertion[assertion.stem] = len(contexts)
        others = [] if extra is None else extra.events(assertion, contexts)
        added += _added(assertion, contexts, others)
        if assertion.observed_by_scanners:
            observed = others or _observed_only(stage, inputs, assertion, contexts)
            events.extend(observed)
            counts.update(_counted(observed))
            continue
        verdict = runner_status(stage, "not_evaluated", NOT_SUPPLIED, detail)
        if not contexts:
            not_applicable = runner_status(stage, "not_applicable", NO_SUBJECT, None)
            events.append(inputs.event(assertion, no_subject(assertion.target.kind), not_applicable, None, None))
            counts["not_applicable"] += 1
        for context in contexts:
            events.append(inputs.event(assertion, context.document["subject"], verdict, None, context.digest))
            counts["not_evaluated"] += 1
        events.extend(others)
        counts.update(_counted(others))
    if settling is not None:
        verdict = runner_status(stage, "not_evaluated", NOT_SUPPLIED, detail)
        for assertion in settling.assertions:
            contexts = settling.contexts_of(assertion)
            for context in contexts:
                events.append(inputs.event(assertion, context.document["subject"], verdict, None, context.digest))
            counts["not_evaluated"] += len(contexts)
            retained.extend((assertion, context) for context in contexts)
            added += len(contexts)
    return checked_run(stage, events, counts, per_assertion, retained, added)


def _evaluated_events(
    stage: Stage,
    inputs: RunInputs,
    evaluator: Evaluator,
    bundle: EvaluatorBundle,
    assertion: CompiledAssertion,
    contexts: list[RedactedContext],
) -> list[dict[str, Any]]:
    """The evaluator's events for ``assertion``, one per input, in input order."""
    evaluation = evaluator.evaluate(bundle.tarball, bundle.tarball_digest, assertion.id, [c.document for c in contexts])
    if len(evaluation.answers) != len(contexts):
        answered = len(evaluation.answers)
        raise EvaluatorError(f"{assertion.id}: The evaluator answered only {answered} of {len(contexts)} inputs.")
    return [
        inputs.event(
            assertion, context.document["subject"], _verdict(stage, answer, context), evaluation.limits, context.digest
        )
        for context, answer in zip(contexts, evaluation.answers, strict=True)
    ]


def evaluate_stage(
    stage: Stage,
    compiled: CompiledSet,
    bundle: EvaluatorBundle,
    binary: OpaBinary,
    evaluator: Evaluator,
    contexts_of: ContextsOf,
    run: RunProvenance,
    *,
    extra: ExtraEvents | None,
    settling: Settling | None,
) -> StageRun:
    """Evaluate every assertion of ``compiled`` — all of ``stage`` — over the subjects each targets.

    Each assertion's results decided elsewhere (``extra``) are recorded beside its evaluator's. The checks an
    earlier stage postponed (``settling``) are evaluated after them, with the same evaluator and bundle.
    """
    ordered = ordered_for_stage(compiled, stage)
    inputs = RunInputs(compiled, bundle, binary, run)
    events: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    per_assertion: dict[str, int] = {}
    retained: list[tuple[CompiledAssertion, RedactedContext]] = []
    added = 0
    for assertion in ordered:
        contexts = contexts_of(assertion)
        retained.extend((assertion, context) for context in contexts)
        per_assertion[assertion.stem] = len(contexts)
        others = [] if extra is None else extra.events(assertion, contexts)
        added += _added(assertion, contexts, others)
        if assertion.observed_by_scanners:
            observed = others or _observed_only(stage, inputs, assertion, contexts)
            events.extend(observed)
            counts.update(_counted(observed))
            continue
        if not contexts:
            not_applicable = runner_status(stage, "not_applicable", NO_SUBJECT, None)
            limits = evaluator.configured_limits()
            events.append(inputs.event(assertion, no_subject(assertion.target.kind), not_applicable, limits, None))
            counts["not_applicable"] += 1
            continue
        evaluated = _evaluated_events(stage, inputs, evaluator, bundle, assertion, contexts)
        events.extend(evaluated)
        counts.update(_counted(evaluated))
        events.extend(others)
        counts.update(_counted(others))
    if settling is not None:
        for assertion in settling.assertions:
            contexts = settling.contexts_of(assertion)
            settled = _evaluated_events(stage, inputs, evaluator, bundle, assertion, contexts)
            events.extend(settled)
            counts.update(_counted(settled))
            retained.extend((assertion, context) for context in contexts)
            added += len(settled)
    return checked_run(stage, events, counts, per_assertion, retained, added)
