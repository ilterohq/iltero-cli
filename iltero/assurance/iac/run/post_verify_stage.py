"""The post-verify stage of ``iac check``. It runs after the deployment, on two readings of the deployed resources.

The pipeline asks the IaC tool to read every resource its state holds back from the cloud, twice, without changing
anything, and gives post-verify both readings. Post-verify builds the drift check: what the later reading found
differing from what the apply left, and what differed in the first reading only. It evaluates the post-verify
assertions against it, and adds its own stage to the unit's record.

It also keeps the identities the second reading holds, as a resource identities document that says it was read from a
refresh-only plan. That document only confirms what the post-deploy stage declared. The record's own identities
stay the post-deploy stage's.

The readings themselves are never kept: they hold every value of every resource. The drift check names addresses
only. The checks that can stop the stage are in ``post_verify_checks.py``.

``--advisory`` is refused: the deployment has happened, so this gate cannot hold it back. A failed check fails the
step unless ``--no-fail-on-difference`` is given. The record shows the failure either way.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from typing import Any, Final

from iltero_schemas.assertions import NO_DRIFT_ID
from iltero_schemas.canonical import canonical_bytes, now_rfc3339_milliseconds
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.redaction.common.apply import RedactionReport

from iltero.assurance.car.build import EvidenceEntry, add_stage, with_change
from iltero.assurance.car.change import iac_change
from iltero.assurance.car.coverage import unit_coverage
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.postponed import postponed_checks
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.opa_binary import resolve_opa
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun
from iltero.assurance.iac.context.deployment import VerificationEnvelope, read_back_blocks, verification_contexts
from iltero.assurance.iac.context.plan import recorded_rules
from iltero.assurance.iac.identity_extract import resource_identities_document
from iltero.assurance.iac.options import IacOptions
from iltero.assurance.iac.run.post_verify_checks import (
    ACTIVITY,
    STAGE,
    PostVerifyInputs,
    Readings,
    check_readings,
    drift_check_of,
    post_verify_inputs,
    read_readings,
)
from iltero.assurance.iac.run.settling import (
    SettlingPlan,
    checked_state,
    settling,
    settling_plan,
)
from iltero.assurance.iac.state_digest import digested
from iltero.assurance.iac.unit_identity import unit_identity
from iltero.assurance.run.attribution import check_same_project
from iltero.assurance.run.findings import findings_of
from iltero.assurance.run.layout import RESOURCE_IDENTITIES_FILE, OutLayout
from iltero.assurance.run.origin import RulePaths, RunTerms
from iltero.assurance.run.prior import (
    Prior,
    check_same_redaction,
    first_assertion_digest,
    prior_envelope,
    prior_provenance,
    read_prior,
    rejoin_run,
)
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import (
    JSON_MEDIA_TYPE,
    AssureOutcome,
    EvaluatorSetup,
    StageFiles,
    evaluate,
    finish,
    keep_stage,
    runner_time,
)
from iltero.assurance.run.stage_record import StageRecord
from iltero.assurance.run.stage_scope import check_rules_in_scope
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import atomic_write_private, ensure_output_dir, exclusive

# What a refresh-only plan's identities are read from.
READ_FROM_REFRESH: Final = "refresh_plan"


@dataclass(frozen=True)
class PostVerifyStage:
    """Everything the stage prepared before it evaluates anything."""

    files: StageFiles
    prior: Prior
    envelope: VerificationEnvelope
    # What redaction found in the drift check. It found nothing, or the stage would have stopped.
    redaction: RedactionReport
    # The resource identities document the second reading holds, as the record keeps it beside the stage.
    identity: dict[str, Any]
    compiled: CompiledSet
    provenance: RunProvenance
    reference_time: ReferenceTime
    run_record: dict[str, Any]
    evaluator: EvaluatorSetup
    # The checks the plan stage postponed, which this stage evaluates again. ``None`` when it postponed none.
    settling: SettlingPlan | None

    @property
    def layout(self) -> OutLayout:
        return self.files.layout


def _identity(inputs: PostVerifyInputs, readings: Readings) -> dict[str, Any]:
    """The resource identities document of the second reading. A refresh applied nothing, so nothing left the state.

    The state is the one the second refresh-only plan read. In a run the server opened it is named by the keyed digest
    of the plan's bytes, as the drift check names the second reading. In a local run it is named by the
    digest of that state as the record's redaction policy leaves it.
    """
    state = digested(
        inputs.origin.terms.digests, readings.second.state, inputs.policy, named=f"{inputs.refresh_plans[1]}"
    )
    record = unit_identity(
        unit=inputs.unit,
        state=state,
        read_from=READ_FROM_REFRESH,
        removal=None,
    )
    return resource_identities_document(record, inputs.unit).model_dump(mode="json", by_alias=True)


def set_up(inputs: PostVerifyInputs, layout: OutLayout, prior: Prior, readings: Readings) -> PostVerifyStage:
    """Make the remaining checks, build the drift check, and build the evaluation input. Nothing is written here."""
    car = prior.car
    origin = inputs.origin
    origin.terms.check_prior(car)
    if inputs.environment is not None and inputs.environment != car.subject.environment_name:
        raise InvalidInputError(
            f"--environment {inputs.environment!r}: This record is for environment {car.subject.environment_name!r}."
        )
    observed_at = now_rfc3339_milliseconds()
    check_readings(readings, car, inputs.minimum_interval_seconds, observed_at)
    drift_check = drift_check_of(readings, car, inputs.minimum_interval_seconds, inputs.origin.terms.digests)
    identity = _identity(inputs, readings)
    redaction = read_back_blocks(drift_check, identity, inputs.policy)
    binary = resolve_opa(inputs.opa_path)
    rules = origin.rules.rules(
        ACTIVITY, STAGE, binary, RulePaths(inputs.assertion_paths, inputs.custom_policy_paths), inputs.scratch
    )
    check_rules_in_scope(inputs.stages, rules.stages_with_rules)
    run = rejoin_run(layout, prior, started_at=observed_at, stages=inputs.stages, units_file=inputs.units_file)
    reference_time = runner_time(observed_at)
    shared = prior_envelope(
        layout,
        car,
        inputs.unit,
        observed_at=observed_at,
        reference_time=reference_time,
        served_environment=origin.terms.served_environment,
        # Only a postponed check reads the plan here, and it reads the plan with the scope the plan stage gave it.
        rules=recorded_rules(car, Stage.PLAN, record_kept_files(prior.record)),
    )
    deployment = iac_change(car).deployment
    if deployment is None:
        raise InvalidInputError("The record has no deployment. Post-verify reads back what a deployment left.")
    checked_state(inputs.state, deployment, postponed_checks(car))
    plan_rules = (
        origin.rules.rules(
            ACTIVITY, Stage.PLAN, binary, RulePaths(inputs.assertion_paths, inputs.custom_policy_paths), inputs.scratch
        ).compiled
        if postponed_checks(car)
        else None
    )
    settles = settling_plan(
        inputs.state,
        car=car,
        deployment=deployment,
        iac_tool=inputs.iac_tool,
        plan_rules=plan_rules,
        policy=inputs.policy,
        digests=origin.terms.digests,
    )
    return PostVerifyStage(
        files=StageFiles(layout, STAGE, observed_at),
        prior=prior,
        envelope=VerificationEnvelope(shared, deployment, drift_check),
        redaction=redaction,
        identity=identity,
        compiled=rules.compiled,
        provenance=prior_provenance(
            car, unit=inputs.unit, executor=inputs.executor, observed_at=observed_at, served_by=None
        ),
        reference_time=reference_time,
        run_record=run,
        evaluator=EvaluatorSetup(binary, inputs.sandbox, inputs.scratch, inputs.scratch_dir, origin.rules),
        settling=settles,
    )


def _retain(
    inputs: PostVerifyInputs, stage: PostVerifyStage, run: StageRun
) -> tuple[list[EvidenceEntry], dict[str, Any]]:
    """Save the files the record keeps, and return their entries for the evidence list.

    The record keeps the stage's inputs, rules and events, and the resource identities document of the second
    reading.
    Neither reading is kept.
    """
    files = stage.files
    directory = ensure_output_dir(stage.layout.stage_dir(STAGE))
    identity_path = directory / RESOURCE_IDENTITIES_FILE
    atomic_write_private(identity_path, canonical_bytes(stage.identity), durable=True)
    evidence = [
        *files.contexts(run.contexts, inputs.policy),
        *files.served_bundle(inputs.origin.rules.kept_bundle()),
        files.own_entry(identity_path, JSON_MEDIA_TYPE),
    ]
    rules_and_events, written = files.rules_and_events(stage.compiled, run)
    evidence.extend(rules_and_events)
    written["scanners"] = None  # this stage is given no scanner report
    return evidence, written


def _record(
    terms: RunTerms,
    stage: PostVerifyStage,
    run: StageRun,
    ran: dict[str, Any],
    evidence: list[EvidenceEntry],
    written: dict[str, Any],
    waiver: str | None,
) -> AssureOutcome:
    """Add the stage and the drift check to the record. Return the exit code and summary.

    ``waiver`` says why a failed drift check does not fail the step, when the project asked so.
    """
    layout = stage.layout
    coverage = unit_coverage(
        ACTIVITY, STAGE, stage.envelope.digest, stage.compiled, run, terms.assertions_origin, excepted_failures=()
    )
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    enforcement_mode = terms.enforcement_mode(STAGE)
    enforced = terms.checks_enforced_in_advisory_mode(IAC_CHANGE, STAGE)
    stage_record = StageRecord(
        observed_at=stage.files.observed_at,
        reference_time=stage.reference_time,
        execution=ran,
        compiled=stage.compiled,
        redaction=stage.redaction.as_dict(),
        written=written,
        outcome=outcome,
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        # This stage reads nothing from the server's reply, so its checks read no approval.
        approvals=None,
        commit_review=None,
        apply_job_details=None,
        values_known_after_deployment=None,
        postponed_checks=None,
        served_exceptions=None,
        resource_redaction=None if stage.settling is None else stage.settling.redaction,
    ).as_dict(STAGE)
    extended = add_stage(
        stage.prior.document, stage=STAGE, stage_record=stage_record, events=run.events, evidence=evidence
    )
    run_record = keep_stage(
        layout,
        STAGE,
        stage_record=stage_record,
        record=with_change(extended, drift_check=stage.envelope.document),
        run=stage.run_record,
        exit_code=outcome_exit_code(outcome),
        # The run's record keeps the stage's own verdict, whatever the step exits with.
        enforcement_mode=enforcement_mode,
        required_assertion_digest=first_assertion_digest(stage.prior),
    )
    return finish(
        activity=ACTIVITY,
        run=run_record,
        unit=layout.unit,
        outcome=outcome,
        events_path=written["events"]["path"],
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        production=terms.production,
        files=stage.files,
        findings=findings_of(run.events, stage.compiled),
        problem=None,
        waiver=waiver,
        checks_only_a_server_decides=(),
    )


def _waiver(run: StageRun, fail_on_difference: bool) -> str | None:
    """Why a failed drift check does not fail the step: the project said so, and the drift check is all that failed.

    A failed assertion of the project's own still fails the step.
    """
    if fail_on_difference:
        return None
    failed = {event["assertion"]["id"] for event in run.events if event["evaluation"]["status"] == "fail"}
    if failed != {NO_DRIFT_ID}:
        return None
    return "Only the drift check failed, and --no-fail-on-difference lets the step pass."


def assure_post_verify(request: AssureRequest, iac: IacOptions) -> AssureOutcome:
    """Run the post-verify stage for one unit. The run's record and the unit's record are locked while it runs."""
    inputs = post_verify_inputs(request, iac)
    layout = OutLayout(inputs.out_dir, inputs.unit)
    with exclusive(layout.run_file), exclusive(layout.car_file):
        prior = read_prior(layout, STAGE, ACTIVITY, request.signing_keys_source)
        check_same_project(prior.car, request.repo)
        check_same_redaction(prior.car, inputs.policy)
        readings = read_readings(inputs)
        stage = set_up(inputs, layout, prior, readings)
        contexts_of = partial(verification_contexts, envelope=stage.envelope)
        settles = (
            None
            if stage.settling is None
            else settling(
                stage.settling, activity=ACTIVITY, envelope=stage.envelope.plan, deployment=stage.envelope.deployment
            )
        )
        run, ran = evaluate(
            STAGE, stage.compiled, contexts_of, stage.provenance, stage.evaluator, extra=None, settling=settles
        )
        evidence, written = _retain(inputs, stage, run)
        waiver = _waiver(run, inputs.fail_on_difference)
        return _record(inputs.origin.terms, stage, run, ran, evidence, written, waiver)
