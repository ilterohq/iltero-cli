"""The unit's record as earlier stages left it, read back before a later stage adds to it.

A later stage adds to the record only when the record expects that stage,
does not have it yet, has no stage that runs after it, and still verifies.
Otherwise the record stays as it was.

A later stage evaluates against what the record says, not against the
working directory: the commit, the environment and the checked plan all
come from the record.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from iltero_schemas.canonical import digest
from iltero_schemas.change_types import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context_parts import OrganizationScope
from iltero_schemas.models.common.event import Executor, ServedBy
from iltero_schemas.models.common.kept_bundles import KEY_NOT_IN_THE_TRUST_SET, KEY_REVOKED
from iltero_schemas.models.common.redaction import RedactionPolicyRef
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.bundle.served_keys import revoked_bundle_keys
from iltero.assurance.bundle.signing_keys import SigningKeyRefusedError, SigningKeysSource, record_keys
from iltero.assurance.car.change import checked_content_of, iac_change
from iltero.assurance.car.completeness import left_out_because, left_out_entry
from iltero.assurance.car.loaded_record import Problem, Record, load_record
from iltero.assurance.car.not_given import not_given_sentences
from iltero.assurance.car.record_package import check_written_paths
from iltero.assurance.car.verify import check_record
from iltero.assurance.context.builder import EvaluationRun, PlanEnvelope, plan_envelope
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.iac.context.plan import TargetedRule
from iltero.assurance.iac.readings import PlanDigest
from iltero.assurance.iac.run.retained import retained_plan
from iltero.assurance.run.after_the_change import REVOKED_EARLIER_KEY, STAGES_AFTER_THE_CHANGE
from iltero.assurance.run.attribution import scope_of
from iltero.assurance.run.explain import change_words, plural, stage_word
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.record import open_run
from iltero.assurance.run.served_environment import ServedEnvironment
from iltero.assurance.run.stage import provenance_of
from iltero.assurance.run.stage_scope import ENVIRONMENT_POLICY, StageScope, same_scope
from iltero.core.exceptions import IntegrityError, InvalidInputError

# The order the stages run in.
_ORDER = list(Stage)


@dataclass(frozen=True)
class Prior:
    """The record as earlier stages left it, after it was verified."""

    car: CAR
    document: dict[str, Any]
    # The digest of the record file as it was read.
    digest: str
    # The record with its kept files, as they were verified.
    record: Record


def require_record(layout: OutLayout, activity: Activity) -> None:
    """Refuse a later stage when the unit has no record under ``--out``: the first stage of ``activity`` has not run
    there."""
    if not layout.car_file.exists():
        first = activity.stages[0].value
        raise InvalidInputError(
            f"There is no {stage_word(first)} stage record for unit {layout.unit!r} under --out. "
            f"Run the {stage_word(first)} stage first."
        )


@dataclass(frozen=True)
class LeftOutStage:
    """A verified record whose run leaves ``stage`` out of scope, because the policy the server holds for the
    environment does not require it. Only the server that opened the run can confirm that."""

    prior: Prior
    stage: Stage


def read_prior(layout: OutLayout, stage: Stage, activity: Activity, signing_keys_source: SigningKeysSource) -> Prior:
    """Read the unit's record before ``stage`` of ``activity`` adds to it. Refuse a record ``stage`` cannot be added to,
    including one that leaves ``stage`` out of scope. ``signing_keys_source`` gives the keys its served bundles are
    checked against."""
    read = read_prior_or_left_out(layout, stage, activity, signing_keys_source)
    if isinstance(read, LeftOutStage):
        raise _not_expected(layout, read.prior.car, stage)
    return read


def read_prior_or_left_out(
    layout: OutLayout, stage: Stage, activity: Activity, signing_keys_source: SigningKeysSource
) -> Prior | LeftOutStage:
    """Read the unit's record before ``stage`` of ``activity`` adds to it, as ``read_prior`` does.

    A record that leaves ``stage`` out because the environment's policy does not require it is returned as a
    ``LeftOutStage`` once it passes every other check, so the caller can ask the server that opened the run. A stage
    left out for any other reason is refused.
    """
    require_record(layout, activity)
    record = load_record(layout.car_file)
    check_written_paths(layout.car_file, record.car)
    name = stage.value
    if record.car.change.activity != activity.name:
        raise InvalidInputError(
            f"{layout.car_file}: This record is about {change_words(record.car.change.activity)}, not "
            f"{change_words(activity.name)}."
        )
    expected = stage in record.car.expected_stages
    entry = left_out_entry(record.car, stage)
    if not expected and (entry is None or entry.reason != ENVIRONMENT_POLICY):
        raise _not_expected(layout, record.car, stage)
    if stage in record.car.stages:
        raise InvalidInputError(
            f"{layout.car_file}: The record already has its {stage_word(name)} stage. Give a new folder with --out."
        )
    later = [s for s in record.car.stages if _ORDER.index(s) > _ORDER.index(stage)]
    if later:
        raise InvalidInputError(
            f"{layout.car_file}: The record already has its {stage_word(later[0].value)} stage, "
            f"which runs after the {stage_word(name)} stage. Give a new folder with --out."
        )
    problems = check_record(record, signing_keys_source).problems
    if problems and stage in STAGES_AFTER_THE_CHANGE:
        _refuse_a_revoked_key(layout, record.car, problems, signing_keys_source)
    not_given = not_given_sentences(problems, record.car, signing_keys_source)
    if not_given is not None:
        raise _not_given(layout, problems, not_given)
    if problems:
        first = problems[0]
        raise IntegrityError(
            f"{layout.car_file}: The record does not verify, so the CLI added nothing to it. It has "
            f"{plural(len(problems), 'problem', 'problems')}. The first is: {str(first).rstrip('.')}."
        )
    prior = Prior(record.car, record.document, digest(record.bytes), record)
    return prior if expected else LeftOutStage(prior, stage)


def _refuse_a_revoked_key(
    layout: OutLayout, car: CAR, problems: Sequence[Problem], signing_keys_source: SigningKeysSource
) -> None:
    """Raise when a stage of ``car`` ran a bundle signed by a key the signing keys file now lists as revoked. The change
    is applied by the stage that asks, and running it again would not help."""
    keys = record_keys(car, signing_keys_source)
    revoked = revoked_bundle_keys(car, keys)
    if not revoked:
        return
    where = signing_keys_source.named(keys[revoked[0]].server)
    error = IntegrityError(
        f"An earlier stage ran a bundle signed by key {revoked[0]}, which the signing keys file {where} lists as "
        f"revoked. The record is {layout.car_file}."
    )
    others = sum(problem.message != KEY_REVOKED for problem in problems)
    also = (f"The record also has {plural(others, 'other problem', 'other problems')}.",) if others else ()
    error.next_steps = (*also, REVOKED_EARLIER_KEY)
    raise error


def _not_given(layout: OutLayout, problems: Sequence[Problem], not_given: tuple[str, ...]) -> IntegrityError:
    """The refusal of a record that could not be checked because a key or a file was not given."""
    key_missing = any(problem.message == KEY_NOT_IN_THE_TRUST_SET for problem in problems)
    failure = SigningKeyRefusedError if key_missing else IntegrityError
    error = failure(f"{layout.car_file}: The CLI could not verify the record.")
    error.next_steps = (*not_given, "Nothing was added to it.")
    return error


def _not_expected(layout: OutLayout, car: CAR, stage: Stage) -> InvalidInputError:
    """The refusal of a stage the record does not expect (exit 5)."""
    return InvalidInputError(
        f"{layout.car_file}: The record does not expect a {stage_word(stage.value)} stage, because "
        f"{left_out_because(car, stage)}."
    )


def rejoin_run(
    layout: OutLayout, prior: Prior, *, started_at: str, stages: StageScope, units_file: dict[str, Any] | None
) -> dict[str, Any]:
    """The run record under ``--out``, checked to be the run of the unit's record, with the same stages in scope."""
    car = prior.car
    run_identity = {"id": car.run.id, "opened_by": car.run.opened_by}
    run = open_run(
        layout,
        run_identity=run_identity,
        content_digest=checked_content_of(prior.document).digest,
        environment=car.subject.environment_name,
        started_at=started_at,
        stages=stages,
        units_file=units_file,
    )
    if run["run"] != run_identity:
        raise IntegrityError(f"{layout.run_file}: This file names a different run from the unit's record.")
    if not same_scope(run, prior.document):
        raise IntegrityError(f"{layout.car_file}: The record and the run's record name different stages in scope.")
    return run


def _first_stage(car: CAR) -> Stage:
    """The stage the record started at: the first of its stages, in the order the stages run."""
    return next(stage for stage in _ORDER if stage in car.stages)


def check_same_redaction(car: CAR, policy: RedactionPolicy) -> None:
    """Refuse a later stage that would redact under another policy than the record's first stage did.

    A record names one redaction policy for all its stages and files, so a reader can trust every redacted file
    the same way.
    """
    first = _first_stage(car)
    if car.stages[first].redaction.policy != RedactionPolicyRef.model_validate(policy.identity()):
        raise InvalidInputError(
            f"The redaction policy changed since the {stage_word(first.value)} stage. "
            "Every stage must redact the same way. Restore the policy, or start again from the "
            f"{stage_word(first.value)} stage with a new --out folder."
        )


def scope_of_record(car: CAR, served: ServedEnvironment | None) -> OrganizationScope:
    """The record's environment, with what the server says of it (``None`` when no server opened the run).

    A stage of a run the server opened learns from the server whether the environment is production and which
    pipeline definitions it allows, as the stage that started the record did. The record states both too, so they must
    agree.
    """
    environment = car.subject.environment
    if environment is None:
        raise InvalidInputError("The record names no environment, so this stage cannot use one.")
    if served is not None:
        if environment.production != served.production:
            said = "production" if served.production else "not production"
            raise IntegrityError(
                f"The server says environment {environment.name} is {said}, but the record this stage extends says "
                "otherwise."
            )
        if tuple(environment.allowed_pipeline_definitions) != served.allowed_pipeline_definitions:
            raise IntegrityError(
                f"The server's list of pipeline definitions for environment {environment.name} differs from the list "
                "in the record that this stage extends."
            )
    return scope_of(environment.name, served)


def prior_envelope(
    layout: OutLayout,
    car: CAR,
    unit: str,
    *,
    observed_at: str,
    reference_time: ReferenceTime,
    served_environment: ServedEnvironment | None,
    rules: Iterable[TargetedRule],
) -> PlanEnvelope:
    """The shared parts of every input of a later stage: the plan the record checked, read back from its file.

    ``rules`` decide the plan's scope: the rules the later stage runs, or the ones the plan stage ran when the later
    stage reads the plan as that stage did."""
    return plan_envelope(
        retained_plan(layout, car),
        run=EvaluationRun(car.run.id, iac_change(car).activity, observed_at),
        reference_time=reference_time,
        scope=scope_of_record(car, served_environment),
        source=car.subject.source,
        unit=unit,
        rules=rules,
    )


def prior_provenance(
    car: CAR, *, unit: str, executor: Executor, observed_at: str, served_by: ServedBy | None
) -> RunProvenance:
    """What every event of a later stage says produced it. Each event names the plan the record checked."""
    return provenance_of(
        run_id=car.run.id,
        unit=unit,
        activity=iac_change(car).activity,
        source_commit=car.subject.source.commit.sha,
        checked_content=PlanDigest.of(iac_change(car).plan).checked(),
        executor=executor,
        observed_at=observed_at,
        served_by=served_by,
    )


def first_assertion_digest(prior: Prior) -> str:
    """The digest of the unit's assertion set: the one of the stage the record started at."""
    return prior.car.stages[_first_stage(prior.car)].coverage.assertions_required.required_assertion_digest
