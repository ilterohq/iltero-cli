"""The post-deploy stage of ``iac check``. It runs after the IaC tool applies the plan.

Post-deploy is given three files from one apply: the applied plan, the
apply log, and the state after the apply. It checks that the plan applied is
the plan the plan stage checked. Then it adds its own stage to the unit's
record.

The pipeline may say instead that the IaC tool could not read the state after
the apply, or could not save it (``--state-unreadable``). Post-deploy then records what the apply log
shows, held to the applied plan only. It records no resource identities, and
its coverage names the state as not read. So the stage exits 6, its record is
incomplete, and post-verify cannot follow it.

Before it evaluates anything, post-deploy makes a series of checks (see
``post_deploy_checks.py``). If one fails, the record stays as it was. The
checks cover these cases:

- There is no plan-stage record for the unit. No one checked the plan before
  it was applied. Post-deploy writes a note and exits with code 8.
- The record already has a post-deploy stage, or no longer verifies.
- The files do not come from the same apply.
- The two plans cannot be compared fairly. This happens when they were
  digested by different versions of iltero, when a saved plan file was
  given at one stage only, when the redaction policy changed, or when the
  environment given is not the record's.
- The plan stage ran after the apply had started, or the log does not say
  when the apply started although something ran.
- The deployment, the apply log's messages or the identities name something
  the redaction policy hides.

The commit, the environment and the checked plan are read from the record,
not from the working directory. The binding check always runs.
``--advisory`` is refused here: the apply has already happened, so every
failure fails the run. The exit code is this stage's own verdict.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from typing import Any

from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.coverage_gaps import StateNotReadGap
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.iac.deployment import Deployment
from iltero_schemas.models.iac.resource_identities import PlanSource
from iltero_schemas.redaction.common.apply import RedactionReport

from iltero.assurance.artifacts.writer import keep_redacted
from iltero.assurance.car.build import EvidenceEntry, add_stage, with_change
from iltero.assurance.car.coverage import unit_coverage
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.opa_binary import resolve_opa
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun
from iltero.assurance.iac.car.binding import not_shown_to_finish
from iltero.assurance.iac.context.deployment import (
    DeploymentEnvelope,
    deployment_block,
    deployment_contexts,
    identity_block,
)
from iltero.assurance.iac.identity.record import Removal
from iltero.assurance.iac.options import IacOptions
from iltero.assurance.iac.readings import DigestedState
from iltero.assurance.iac.run.kept_apply_log import kept_apply_log
from iltero.assurance.iac.run.notes import refusals_of
from iltero.assurance.iac.run.plan_stage import keep_redacted_plan
from iltero.assurance.iac.run.post_deploy_checks import (
    HIDDEN_BY_POLICY,
    NO_APPLY_START,
    PLAN_AFTER_APPLY,
    REPLAN_AFTER_APPLY,
    Applied,
    PostDeployInputs,
    apply_started,
    comparable,
    covered_by_the_plan,
    diagnostics_shown,
    plan_before,
    post_deploy_inputs,
    read_apply,
    refusing,
    unbound,
)
from iltero.assurance.iac.run.replan import replan_before_the_apply
from iltero.assurance.iac.unit_identity import unit_identity
from iltero.assurance.run.attribution import check_same_project
from iltero.assurance.run.explain import sentence
from iltero.assurance.run.findings import findings_of
from iltero.assurance.run.layout import OutLayout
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
    AssureOutcome,
    EvaluatorSetup,
    StageFiles,
    StageProblem,
    evaluate,
    finish,
    keep_stage,
    runner_time,
)
from iltero.assurance.run.stage_record import StageRecord
from iltero.assurance.run.stage_scope import check_rules_in_scope
from iltero.core.console import print_warning
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import ensure_output_dir, exclusive

STAGE = Stage.POST_DEPLOY
# The activity this stage belongs to: an infrastructure-as-code change.
ACTIVITY = IAC_CHANGE
# The gap the stage's coverage names when the state after the apply was not read. It is the stage's own, so it
# names no other stage.
STATE_NOT_READ_GAP = StateNotReadGap(kind="state_not_read", stage=None).model_dump(mode="json")
# The names the evidence list gives the two files this stage keeps, after the part each plays.
APPLIED_PLAN_ROLE = "applied-plan"
APPLY_LOG_ROLE = "apply-log-reading"


@dataclass(frozen=True)
class Checked:
    """The parts of the record that the checks produced: the deployment and the identities."""

    deployment: Deployment
    # What redaction found in the deployment part. It found nothing, or the check would have refused.
    redaction: RedactionReport
    # ``None`` when the state after the apply was not read: only the state gives the identities.
    identity: dict[str, Any] | None


def _checked(inputs: PostDeployInputs, layout: OutLayout, prior: Prior, applied: Applied) -> Checked:
    """Make the checks that need both the record and the files, then build the deployment and the identities."""
    car = prior.car
    comparable(car, applied.facts.digest, inputs)
    with refusing(layout, applied, NO_APPLY_START):
        started_at = apply_started(applied.reading.apply)
    with refusing(layout, applied, PLAN_AFTER_APPLY):
        plan_before(car, started_at)
    with refusing(layout, applied, REPLAN_AFTER_APPLY):
        replan_before_the_apply(car, started_at)
    with refusing(layout, applied, HIDDEN_BY_POLICY):
        deployment, redaction = deployment_block(applied.facts, applied.plan, applied.reading.apply, inputs.policy)
        diagnostics_shown(applied)
        identity_part = None if applied.state is None else _identity(inputs, applied, applied.state)
    return Checked(deployment, redaction, identity_part)


def _identity(inputs: PostDeployInputs, applied: Applied, state: DigestedState) -> dict[str, Any]:
    """The identities the state after the apply gives, checked against the redaction policy."""
    digest = applied.facts.digest
    identity = unit_identity(
        unit=inputs.unit,
        # The same digest the apply names the state by.
        state=state,
        read_from="state_file",
        removal=Removal(
            plan=PlanSource(digest=digest.value, digest_version=digest.version),
            departures=applied.reading.departures,
            apply=applied.reading.apply,
        ),
    )
    identity_part = identity_block(identity, applied.hidden, applied.plan, inputs.policy)
    covered_by_the_plan(applied, inputs.policy, identity_part)
    return identity_part


@dataclass(frozen=True)
class PostDeployStage:
    """Everything the stage prepared before it evaluates anything."""

    files: StageFiles
    prior: Prior
    applied: Applied
    envelope: DeploymentEnvelope
    checked: Checked
    compiled: CompiledSet
    provenance: RunProvenance
    reference_time: ReferenceTime
    run_record: dict[str, Any]
    evaluator: EvaluatorSetup

    @property
    def layout(self) -> OutLayout:
        return self.files.layout


def set_up(inputs: PostDeployInputs, layout: OutLayout, prior: Prior, applied: Applied) -> PostDeployStage:
    """Make the remaining checks, then build the evaluation input. Only a refusal note is written here."""
    car = prior.car
    origin = inputs.origin
    origin.terms.check_prior(car)
    checked = _checked(inputs, layout, prior, applied)
    binary = resolve_opa(inputs.opa_path)
    rules = origin.rules.rules(
        ACTIVITY, STAGE, binary, RulePaths(inputs.assertion_paths, inputs.custom_policy_paths), inputs.scratch
    )
    check_rules_in_scope(inputs.stages, rules.stages_with_rules)
    compiled = rules.compiled
    observed_at = now_rfc3339_milliseconds()
    run = rejoin_run(layout, prior, started_at=observed_at, stages=inputs.stages, units_file=inputs.units_file)
    reference_time = runner_time(observed_at)
    shared = prior_envelope(
        layout,
        car,
        inputs.unit,
        observed_at=observed_at,
        reference_time=reference_time,
        served_environment=inputs.origin.terms.served_environment,
        rules=compiled.assertions,
    )
    # Every event names the checked plan, even when another plan was applied.
    provenance = prior_provenance(
        car, unit=inputs.unit, executor=inputs.executor, observed_at=observed_at, served_by=None
    )
    return PostDeployStage(
        files=StageFiles(layout, STAGE, observed_at),
        prior=prior,
        applied=applied,
        envelope=DeploymentEnvelope(shared, checked.deployment),
        checked=checked,
        compiled=compiled,
        provenance=provenance,
        reference_time=reference_time,
        run_record=run,
        evaluator=EvaluatorSetup(binary, inputs.sandbox, inputs.scratch, inputs.scratch_dir, origin.rules),
    )


def _retain(
    inputs: PostDeployInputs, stage: PostDeployStage, run: StageRun
) -> tuple[list[EvidenceEntry], dict[str, Any]]:
    """Save the files the record keeps, and return their entries for the evidence list.

    The record keeps the applied plan and what was read from the apply log,
    both redacted. It also keeps the stage's inputs, rules and events, and
    the refusal notes that earlier attempts on this record left.

    The state itself is never saved, because it holds every value of every
    resource, secrets included. The record keeps only what was read from it:
    the resource identities, and the state's digest.
    """
    files, applied, layout = stage.files, stage.applied, stage.layout
    # The very copy the applied plan's digest was made from, so a reader works out the same digest from the kept file.
    digests = inputs.origin.terms.digests
    plan_artifact = keep_redacted_plan(
        applied.facts.kept_copy,
        applied.plan,
        applied.iac_tool,
        inputs.applied_plan,
        layout,
        source_digest=digests.given_file(applied.plan.source_digest),
    )
    log_artifact = keep_redacted(
        kept_apply_log(applied, inputs.policy, inputs.apply_log),
        source=inputs.apply_log,
        source_digest=digests.given_file(applied.log.source_digest),
        collector=applied.iac_tool.apply_collector,
        out_dir=layout.unit_dir,
    )
    ensure_output_dir(layout.stage_dir(STAGE))
    evidence = [
        files.role_entry(plan_artifact, APPLIED_PLAN_ROLE),
        files.role_entry(log_artifact, APPLY_LOG_ROLE),
        *files.contexts(run.contexts, inputs.policy),
        *files.served_bundle(inputs.origin.rules.kept_bundle()),
    ]
    rules_and_events, written = files.rules_and_events(stage.compiled, run)
    evidence.extend(rules_and_events)
    evidence.extend(files.note_entry(path, inputs.policy) for path in refusals_of(layout, stage.prior.car.run.id))
    written["scanners"] = None  # this stage is given no scanner report
    return evidence, written


def _record(
    terms: RunTerms,
    stage: PostDeployStage,
    run: StageRun,
    ran: dict[str, Any],
    evidence: list[EvidenceEntry],
    written: dict[str, Any],
) -> AssureOutcome:
    """Add the stage, the deployment and the identities to the record. Return the exit code and summary."""
    layout = stage.layout
    coverage = unit_coverage(
        ACTIVITY, STAGE, stage.envelope.digest, stage.compiled, run, terms.assertions_origin, excepted_failures=()
    )
    if stage.applied.state is None:
        coverage["gaps"].append(dict(STATE_NOT_READ_GAP))
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    enforcement_mode = terms.enforcement_mode(STAGE)
    enforced = terms.checks_enforced_in_advisory_mode(ACTIVITY, STAGE)
    stage_record = StageRecord(
        observed_at=stage.files.observed_at,
        reference_time=stage.reference_time,
        execution=ran,
        compiled=stage.compiled,
        redaction=stage.checked.redaction.as_dict(),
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
        resource_redaction=None,
    ).as_dict(STAGE)
    extended = add_stage(
        stage.prior.document, stage=STAGE, stage_record=stage_record, events=run.events, evidence=evidence
    )
    run_record = keep_stage(
        layout,
        STAGE,
        stage_record=stage_record,
        record=with_change(extended, deployment=stage.envelope.document, identity=stage.checked.identity),
        run=stage.run_record,
        exit_code=outcome_exit_code(outcome),
        # Nothing is waived after the apply.
        enforcement_mode=enforcement_mode,
        required_assertion_digest=first_assertion_digest(stage.prior),
    )
    # The stage's checks can all pass after an apply that did not finish, so the person is told.
    unfinished = not_shown_to_finish(stage.checked.deployment.apply)
    if unfinished is not None:
        print_warning(sentence(unfinished))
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
        problem=_approval_missing(terms, stage.prior),
        waiver=None,
        checks_only_a_server_decides=(),
    )


def _approval_missing(terms: RunTerms, prior: Prior) -> StageProblem | None:
    """The problem of a run that expects a pre-deploy stage the unit's record does not have, once the apply is recorded.

    The stages the run expects come from the server, never from the record under --out. A local run
    never expects a pre-deploy stage. The apply has happened, so the stage is still recorded. The record then shows
    what was applied.
    """
    served = terms.served
    if served is None or Stage.PRE_DEPLOY not in served.expected_stages or Stage.PRE_DEPLOY in prior.car.stages:
        return None
    return StageProblem(
        ExitCode.INTEGRITY_FAILED,
        "The post-deploy stage recorded the apply, but the unit's record under --out has no pre-deploy approval "
        "stage, which this run expects. So the record holds no evidence that the change was approved before it was "
        "applied. Either the pre-deploy stage did not run, or this job was given a copy of the record from before it "
        "ran.",
    )


def assure_post_deploy(request: AssureRequest, iac: IacOptions) -> AssureOutcome:
    """Run the post-deploy stage for one unit. The run's record and the unit's record are locked while it runs."""
    inputs = post_deploy_inputs(request, iac)
    layout = OutLayout(inputs.out_dir, inputs.unit)
    ensure_output_dir(layout.unit_dir)
    # The run's record is shared by every unit of the run.
    with exclusive(layout.run_file), exclusive(layout.car_file):
        prior = read_prior(layout, STAGE, ACTIVITY, request.signing_keys_source) if layout.car_file.exists() else None
        # Before any note names this run: a note's text is masked under the policy, which must be the record's.
        if prior is not None:
            check_same_project(prior.car, request.repo)
            check_same_redaction(prior.car, inputs.policy)
        applied = read_apply(inputs, layout, prior)
        if prior is None:
            unbound(layout, applied)
        stage = set_up(inputs, layout, prior, applied)
        contexts_of = partial(deployment_contexts, envelope=stage.envelope)
        run, ran = evaluate(
            STAGE, stage.compiled, contexts_of, stage.provenance, stage.evaluator, extra=None, settling=None
        )
        evidence, written = _retain(inputs, stage, run)
        return _record(inputs.origin.terms, stage, run, ran, evidence, written)
