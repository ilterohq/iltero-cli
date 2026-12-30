"""The pre-deploy stage of ``iac check``. It is the approval gate before the IaC tool applies the plan.

Pre-deploy is given no files. It reads the unit's record as the plan stage
left it, and evaluates the change against the parts only the server holds:
approvals, earlier evaluations and whether the change's commits
were reviewed. The stage runs only in a run a server opened. No local file can supply an approval.

Each unit has its own change, and its pre-deploy stage fixes it: a digest
over the unit's plan. An approval names that digest, so it approves exactly
that plan. Once the unit's change is fixed, the CLI refuses a new plan for
that unit. Other units of the run stay open, so units can be planned,
approved and applied one after another.

The commit, the environment and the checked plan are read from the record,
not from the working directory. The exit code is this stage's own verdict.
Like the plan stage, it happens before anything is deployed, so the run's
enforcement mode may waive a failed or undecided check. It never waives one of
the apply job's checks that ended other than passed or not applicable.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.redaction.common.apply import RedactionReport
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.car.build import EvidenceEntry, add_stage, with_change
from iltero.assurance.car.change import iac_change
from iltero.assurance.car.coverage import unit_coverage
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.evaluation.opa_binary import resolve_opa
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun
from iltero.assurance.iac.context.change import ChangeEnvelope, change_contexts, change_envelope
from iltero.assurance.iac.options import IacOptions, post_verify_options
from iltero.assurance.iac.readings import PlanDigest
from iltero.assurance.iac.run.apply_job import ApplyJobFiles, pre_deploy_reference_time
from iltero.assurance.iac.run.replan import compares_a_replan, replan_check
from iltero.assurance.run.attribution import check_same_project, executor_of
from iltero.assurance.run.findings import findings_of
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RulePaths, RunOrigin
from iltero.assurance.run.prior import (
    Prior,
    check_same_redaction,
    first_assertion_digest,
    prior_envelope,
    prior_provenance,
    read_prior,
    rejoin_run,
    require_record,
)
from iltero.assurance.run.record import fix_change, units_file_record
from iltero.assurance.run.request import AssureRequest, refuse_unused
from iltero.assurance.run.stage import (
    AssureOutcome,
    EvaluatorSetup,
    StageFiles,
    evaluate,
    finish,
    keep_stage,
)
from iltero.assurance.run.stage_record import StageRecord
from iltero.assurance.run.stage_scope import (
    StageScope,
    check_rules_in_scope,
    stage_scope_of,
)
from iltero.assurance.server_reply import kept_apply_job_details, kept_part
from iltero.config.units import project_units
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from iltero.core.fs import ensure_output_dir, exclusive

STAGE = Stage.PRE_DEPLOY
# The activity this stage belongs to: an infrastructure-as-code change.
ACTIVITY = IAC_CHANGE


@dataclass(frozen=True)
class PreDeployInputs:
    """Everything the pre-deploy stage needs. The command fills it in. The stage never reads options itself."""

    # The environment comes from the record. If this is given, it must match the record's.
    environment: str | None
    assertion_paths: list[Path]
    custom_policy_paths: list[Path]
    policy: RedactionPolicy
    executor: Executor
    unit: str
    out_dir: Path
    scratch: Path
    scratch_dir: Path
    opa_path: Path | None
    sandbox: Sandbox
    # Which stages the project declares now. It must be the scope the run was started with.
    stages: StageScope
    # The units file the project declares, as the run records it; ``None`` without one.
    units_file: dict[str, Any] | None
    # Who opened the run, and the reply it holds for this stage.
    origin: RunOrigin
    # The files the job that applies the change gave, as the CLI read and checked them; ``None`` when there are none.
    apply_job: ApplyJobFiles | None


def pre_deploy_inputs(request: AssureRequest, iac: IacOptions) -> PreDeployInputs:
    """Build the stage's inputs from the options. Refuse an option that has no meaning at this stage."""
    unused = {
        "--apply-log": iac.apply_log,
        "--state": iac.state,
        "--state-unreadable": iac.state_unreadable,
        "--scanner/--scanner-report": request.scans,
        "--scanner-check-mapping": iac.scanner_check_mapping,
        "--require-scanner": iac.scanners_required_by_option,
        "--local-exceptions": iac.local_exceptions,
        **post_verify_options(iac),
    }
    refuse_unused(STAGE, unused)
    paths = request.origin.rules.paths(request.rule_options, required=False)
    return PreDeployInputs(
        environment=request.environment,
        assertion_paths=paths.assertions,
        custom_policy_paths=paths.custom_policies,
        policy=request.policy,
        executor=executor_of(),
        unit=request.unit,
        out_dir=request.out_dir,
        scratch=request.scratch,
        scratch_dir=request.scratch_dir,
        opa_path=request.opa_path,
        sandbox=request.sandbox,
        stages=request.origin.terms.stage_scope(stage_scope_of(request.config, iac.tool.name)),
        units_file=units_file_record(project_units(request.config)),
        origin=request.origin,
        apply_job=iac.apply_job,
    )


@dataclass(frozen=True)
class PreDeployStage:
    """Everything the stage prepared before it evaluates anything."""

    files: StageFiles
    prior: Prior
    envelope: ChangeEnvelope
    # What redaction found in the reply.
    redaction: RedactionReport
    compiled: CompiledSet
    provenance: RunProvenance
    reference_time: ReferenceTime
    run_record: dict[str, Any]
    evaluator: EvaluatorSetup
    # The re-plan check, as the record and every input hold it; ``None`` when the job gave no re-plan.
    replan_check: dict[str, Any] | None

    @property
    def layout(self) -> OutLayout:
        return self.files.layout


def set_up(inputs: PreDeployInputs, layout: OutLayout, prior: Prior) -> PreDeployStage:
    """Check the record and the reply against the run, fix the unit's change, and build the evaluation input."""
    car = prior.car
    origin = inputs.origin
    origin.terms.check_prior(car)
    if inputs.environment is not None and inputs.environment != car.subject.environment_name:
        raise InvalidInputError(
            f"--environment {inputs.environment!r}: This record is for environment {car.subject.environment_name!r}."
        )
    check_same_redaction(car, inputs.policy)
    binary = resolve_opa(inputs.opa_path)
    paths = RulePaths(inputs.assertion_paths, inputs.custom_policy_paths)
    rules = origin.rules.rules(ACTIVITY, STAGE, binary, paths, inputs.scratch)
    check_rules_in_scope(inputs.stages, rules.stages_with_rules)
    observed_at = now_rfc3339_milliseconds()
    # Compared under the record's own redaction policy, checked above, and before anything is written.
    replan = _replan_check(inputs, layout, car, observed_at)
    rejoined = rejoin_run(layout, prior, started_at=observed_at, stages=inputs.stages, units_file=inputs.units_file)
    run = fix_change(rejoined, layout, PlanDigest.of(iac_change(car).plan))
    change_digest = run["units"][inputs.unit]["change_digest"]
    origin.reply.check_change(change_digest)
    origin.reply.check_approvals(change_digest, car.run.id)
    reference_time = pre_deploy_reference_time(origin.reply.apply_job_details, observed_at)
    origin.reply.check_decided_by(reference_time)
    shared = prior_envelope(
        layout,
        car,
        inputs.unit,
        observed_at=observed_at,
        reference_time=reference_time,
        served_environment=inputs.origin.terms.served_environment,
        rules=rules.compiled.assertions,
    )
    envelope, redaction = change_envelope(shared, origin.reply, inputs.policy, replan)
    # The reply was checked against the run's change. The inputs and the record must name that same change.
    if envelope.change_digest != change_digest:
        raise EvaluatorError(
            f"The evaluation inputs are for change {envelope.change_digest}, but this run checks change "
            f"{change_digest}."
        )
    provenance = prior_provenance(
        car, unit=inputs.unit, executor=inputs.executor, observed_at=observed_at, served_by=origin.reply.served_by
    )
    return PreDeployStage(
        files=StageFiles(layout, STAGE, observed_at),
        prior=prior,
        envelope=envelope,
        redaction=redaction,
        compiled=rules.compiled,
        provenance=provenance,
        reference_time=reference_time,
        run_record=run,
        evaluator=EvaluatorSetup(binary, inputs.sandbox, inputs.scratch, inputs.scratch_dir, origin.rules),
        replan_check=replan,
    )


def _replan_check(inputs: PreDeployInputs, layout: OutLayout, car: CAR, observed_at: str) -> dict[str, Any] | None:
    """The re-plan check of the re-plan the apply job gave, or ``None`` when it gave none."""
    files = inputs.apply_job
    if files is None or files.replan is None:
        return None
    if not compares_a_replan(inputs.origin.reply.apply_job_details):
        return None
    return replan_check(car, layout.out_dir, files.rendered_plan, files.replan, inputs.policy, observed_at)


def _retain(
    inputs: PreDeployInputs, stage: PreDeployStage, run: StageRun
) -> tuple[list[EvidenceEntry], dict[str, Any]]:
    """Save the stage's inputs, rules and events, and the bundle a server served. Return their register lines."""
    files = stage.files
    ensure_output_dir(stage.layout.stage_dir(STAGE))
    evidence = [*files.contexts(run.contexts, inputs.policy), *files.served_bundle(inputs.origin.rules.kept_bundle())]
    rules_and_events, written = files.rules_and_events(stage.compiled, run)
    evidence.extend(rules_and_events)
    written["scanners"] = None  # this stage is given no scanner report
    return evidence, written


def _record(
    origin: RunOrigin,
    stage: PreDeployStage,
    run: StageRun,
    ran: dict[str, Any],
    evidence: list[EvidenceEntry],
    written: dict[str, Any],
) -> AssureOutcome:
    """Add the stage to the record. Return the exit code and the summary."""
    terms = origin.terms
    change_digest = stage.envelope.change_digest
    coverage = unit_coverage(
        ACTIVITY, STAGE, change_digest, stage.compiled, run, terms.assertions_origin, excepted_failures=()
    )
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    enforcement_mode = terms.enforcement_mode(STAGE)
    enforced = terms.checks_enforced_in_advisory_mode(ACTIVITY, STAGE)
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
        # The approvals and the commit review every input carried, or the marker that says why the stage kept none.
        approvals=kept_part(stage.envelope.given_parts, "approvals", run.events),
        commit_review=kept_part(stage.envelope.given_parts, "commit_review", run.events),
        apply_job_details=kept_apply_job_details(stage.envelope.given_parts, run.events),
        values_known_after_deployment=None,
        postponed_checks=None,
        served_exceptions=None,
        resource_redaction=None,
    ).as_dict(STAGE)
    extended = add_stage(
        with_change(stage.prior.document, replan_check=stage.replan_check),
        stage=STAGE,
        stage_record=stage_record,
        events=run.events,
        evidence=evidence,
    )
    run_record = keep_stage(
        stage.layout,
        STAGE,
        stage_record=stage_record,
        record=extended,
        run=stage.run_record,
        exit_code=outcome_exit_code(outcome),
        enforcement_mode=enforcement_mode,
        required_assertion_digest=first_assertion_digest(stage.prior),
    )
    return finish(
        activity=ACTIVITY,
        run=run_record,
        unit=stage.layout.unit,
        outcome=outcome,
        events_path=written["events"]["path"],
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        production=terms.production,
        files=stage.files,
        findings=findings_of(run.events, stage.compiled),
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )


def assure_pre_deploy(request: AssureRequest, iac: IacOptions) -> AssureOutcome:
    """Run the pre-deploy stage for one unit. The run's record and the unit's record are locked while it runs."""
    inputs = pre_deploy_inputs(request, iac)
    layout = OutLayout(inputs.out_dir, inputs.unit)
    # Before the locks below, which would create the record's file.
    require_record(layout, ACTIVITY)
    # The run's record is shared by every unit, and this stage fixes the unit's change in it.
    with exclusive(layout.run_file), exclusive(layout.car_file):
        prior = read_prior(layout, STAGE, ACTIVITY, request.signing_keys_source)
        check_same_project(prior.car, request.repo)
        stage = set_up(inputs, layout, prior)
        contexts_of = partial(change_contexts, envelope=stage.envelope)
        run, ran = evaluate(
            STAGE, stage.compiled, contexts_of, stage.provenance, stage.evaluator, extra=None, settling=None
        )
        evidence, written = _retain(inputs, stage, run)
        return _record(inputs.origin, stage, run, ran, evidence, written)
