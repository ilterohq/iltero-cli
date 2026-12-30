"""What the three stages of an image deployment share: their inputs, their rules, and how each writes its stage.

An image deployment's record starts at its pre-deploy stage, where the
change is approved. Its post-deploy stage records the image the pipeline
reports it deployed, and its post-verify stage what the workload ran when the
pipeline read it. Every stage of the record redacts under one policy, and
names the unit's change by one digest.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Final

from iltero_schemas.change_types import IMAGE_DEPLOY, ImageDeploy
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import CheckedImage, checked_image
from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.event import Executor, ServedBy
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.redaction.common.apply import RedactionReport
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.car.build import EvidenceEntry, add_stage, with_change
from iltero.assurance.car.coverage import unit_coverage
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.context.builder import EvaluationRun
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.evaluation.opa_binary import OpaBinary, resolve_opa
from iltero.assurance.evaluation.runner import StageRun
from iltero.assurance.image.deploy.context import DeployEnvelope, deploy_contexts, image_change
from iltero.assurance.image.deploy.options import DeployOptions
from iltero.assurance.image.reference import ImageReference, image_reference
from iltero.assurance.run.attribution import check_same_project, executor_of
from iltero.assurance.run.findings import findings_of
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RulePaths, RunOrigin
from iltero.assurance.run.prior import Prior, check_same_redaction, first_assertion_digest, scope_of_record
from iltero.assurance.run.record import units_file_record
from iltero.assurance.run.request import AssureRequest, refuse_unused
from iltero.assurance.run.served_exceptions import AppliedServedExceptions
from iltero.assurance.run.stage import (
    AssureOutcome,
    EvaluatorSetup,
    StageFiles,
    evaluate,
    finish,
    keep_stage,
    provenance_of,
)
from iltero.assurance.run.stage_record import StageRecord
from iltero.assurance.run.stage_scope import StageScope, check_rules_in_scope
from iltero.config.load import LoadedConfig
from iltero.config.units import project_units
from iltero.core.exceptions import InvalidInputError, UsageError

ACTIVITY: Final = IMAGE_DEPLOY
# A deployment the project declares expects all three of its stages, and leaves none out. In a run the server opened,
# the server's policy for the environment decides whether it expects the post-verify stage.
DEPLOY_SCOPE: Final = StageScope(IMAGE_DEPLOY, tuple(IMAGE_DEPLOY.stages), ())


@dataclass(frozen=True)
class DeployInputs:
    """Everything a stage of the deployment is given; the command resolves it, and the stage never reads options."""

    options: DeployOptions
    # ``--environment`` as given, or ``None``.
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
    units_file: dict[str, Any] | None
    origin: RunOrigin
    # The project folder and its configuration, which give the source and the environment at the first stage.
    repo: Path
    config: LoadedConfig | None


def deploy_inputs(
    request: AssureRequest, options: DeployOptions, stage: Stage, unused: Mapping[str, object]
) -> DeployInputs:
    """The stage's inputs from the options. Refuse an option that has no meaning at ``stage``."""
    shared_unused: dict[str, object] = {}
    if stage is not Stage.PRE_DEPLOY:
        shared_unused["--advisory"] = request.advisory
    refuse_unused(stage, {**shared_unused, **unused})
    paths = request.origin.rules.paths(request.rule_options, required=False)
    return DeployInputs(
        options=options,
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
        units_file=units_file_record(project_units(request.config)),
        origin=request.origin,
        repo=request.repo,
        config=request.config,
    )


def deploy_scope(inputs: DeployInputs) -> StageScope:
    """The stages the record expects: all three in a local run, the server's in a run it opened."""
    return inputs.origin.terms.stage_scope(DEPLOY_SCOPE)


def deployed_image(options: DeployOptions) -> ImageReference:
    """The image ``--image`` names, by its digest. A deployment names no tag: the record ties none to the digest."""
    if options.image is None:
        raise UsageError("--image is required. Give the image the deployment deploys, as repository@sha256:<digest>.")
    image = image_reference(options.image)
    if image.tag is not None:
        raise UsageError(f"--image {options.image!r}: Name the deployed image by its digest alone, without a tag.")
    return image


def check_environment(inputs: DeployInputs, recorded: str | None) -> None:
    """Refuse an ``--environment`` other than the one the record was started for."""
    if inputs.environment is not None and inputs.environment != recorded:
        raise InvalidInputError(f"--environment {inputs.environment!r}: This record is for environment {recorded!r}.")


def recorded_change(prior: Prior) -> ImageDeploy:
    """The deployment the record describes. ``read_prior`` has already refused a record of another activity."""
    change = prior.car.change
    if not isinstance(change, ImageDeploy):
        raise TypeError(f"the record is of the {change.activity} activity")
    return change


def check_later_stage(inputs: DeployInputs, prior: Prior) -> ImageDeploy:
    """Check that a later stage may add to the record: the same run, environment and redaction policy. Return the
    deployment the record describes."""
    car = prior.car
    inputs.origin.terms.check_prior(car)
    check_same_project(car, inputs.repo)
    check_environment(inputs, car.subject.environment_name)
    check_same_redaction(car, inputs.policy)
    return recorded_change(prior)


def recorded_envelope(
    inputs: DeployInputs, prior: Prior, reference_time: ReferenceTime, parts: dict[str, Any]
) -> DeployEnvelope:
    """The envelope of a later stage's input: the record's scope, source and change, and the stage's own ``parts``."""
    car = prior.car
    deploy = recorded_change(prior)
    terms = inputs.origin.terms
    change = image_change(
        deploy.digest,
        deploy.image.repository,
        deploy.image.digest,
        deploy.build,
        # The build is unknown exactly when the production flag is: both come from the server's answer.
        opened_by_server=terms.production is not None,
    )
    scope = scope_of_record(car, terms.served_environment)
    return DeployEnvelope(
        EvaluationRun(car.run.id, ACTIVITY.name, reference_time.value),
        inputs.unit,
        common_parts(scope, reference_time, car.subject.source, change),
        parts,
    )


def evaluate_later_stage(
    inputs: DeployInputs, rules: StageRules, envelope: DeployEnvelope, prior: Prior, stage: Stage
) -> tuple[StageRun, dict[str, Any]]:
    """Evaluate a later stage's rules over its one input. Such a stage reads nothing from the server's reply."""
    deploy = recorded_change(prior)
    return evaluate_stage(
        inputs,
        rules,
        envelope,
        stage=stage,
        source_commit=prior.car.subject.source.commit.sha,
        checked_content=checked_image(deploy.image.repository, deploy.image.digest),
        served_by=None,
    )


def common_parts(
    scope: OrganizationScope, reference_time: ReferenceTime, source: Source, change: dict[str, Any]
) -> dict[str, Any]:
    """The parts every input of a stage carries, as the contract writes them."""
    return {
        "organization_scope": scope.model_dump(mode="json", by_alias=True),
        "reference_time": reference_time.model_dump(mode="json", by_alias=True),
        "source": source.model_dump(mode="json", by_alias=True),
        "change": change,
    }


@dataclass(frozen=True)
class StageRules:
    """The rules a stage evaluates, and the evaluator it runs them with."""

    binary: OpaBinary | None
    compiled: CompiledSet


def stage_rules(inputs: DeployInputs, stage: Stage) -> StageRules:
    """The rules ``stage`` evaluates. Refuse a project with rules for a stage the deployment leaves out."""
    binary = resolve_opa(inputs.opa_path)
    paths = RulePaths(inputs.assertion_paths, inputs.custom_policy_paths)
    rules = inputs.origin.rules.rules(ACTIVITY, stage, binary, paths, inputs.scratch)
    check_rules_in_scope(DEPLOY_SCOPE, rules.stages_with_rules)
    return StageRules(binary, rules.compiled)


def evaluate_stage(
    inputs: DeployInputs,
    rules: StageRules,
    envelope: DeployEnvelope,
    *,
    stage: Stage,
    source_commit: str,
    checked_content: CheckedImage,
    served_by: ServedBy | None,
) -> tuple[StageRun, dict[str, Any]]:
    """Evaluate every rule of ``stage`` over its one input."""
    provenance = provenance_of(
        run_id=envelope.run.id,
        unit=inputs.unit,
        activity=ACTIVITY.name,
        source_commit=source_commit,
        checked_content=checked_content,
        executor=inputs.executor,
        observed_at=envelope.run.timestamp,
        served_by=served_by,
    )
    evaluator = EvaluatorSetup(rules.binary, inputs.sandbox, inputs.scratch, inputs.scratch_dir, inputs.origin.rules)
    contexts_of = partial(deploy_contexts, envelope=envelope, stage=stage)
    return evaluate(stage, rules.compiled, contexts_of, provenance, evaluator, extra=None, settling=None)


@dataclass(frozen=True)
class Evaluated:
    """What a stage evaluated, and what it writes about it."""

    stage_files: StageFiles
    reference_time: ReferenceTime
    compiled: CompiledSet
    run: StageRun
    ran: dict[str, Any]
    redaction: RedactionReport
    # The digest of the stage's one subject, as the stage counts it.
    source_digest: str
    # The approvals the stage's checks read, or the unknown marker; ``None`` at a stage whose inputs carry none.
    approvals: list[Any] | dict[str, Any] | None
    # The commit review the stage's checks read, or the unknown marker; ``None`` at a stage whose inputs carry none.
    commit_review: dict[str, Any] | None
    # The stage's copy of the exceptions the server served it, and the failures they cover. ``None`` in a local run,
    # and at every stage but the pre-deploy stage, which alone applies served exceptions.
    served_exceptions: AppliedServedExceptions | None


def write_stage(
    inputs: DeployInputs,
    evaluated: Evaluated,
    *,
    document: dict[str, Any],
    run_record: dict[str, Any],
    evidence: list[EvidenceEntry],
    required_assertion_digest: str | None,
) -> AssureOutcome:
    """Add the stage to the record ``document`` and write it. Return the exit code and the summary.

    ``required_assertion_digest`` is the digest of the assertion set of the record's first stage; ``None`` at that
    stage, which fixes it.
    """
    stage_files = evaluated.stage_files
    stage, layout = stage_files.stage, stage_files.layout
    terms = inputs.origin.terms
    applied = evaluated.served_exceptions
    files = [
        *evidence,
        *stage_files.contexts(evaluated.run.contexts, inputs.policy),
        *stage_files.served_bundle(inputs.origin.rules.kept_bundle()),
    ]
    rules_and_events, written = stage_files.rules_and_events(evaluated.compiled, evaluated.run)
    files.extend(rules_and_events)
    # The copy of the served exceptions comes last, as at the plan stage of an IaC change.
    if applied is not None:
        files.append(applied.entry)
    # The scanners block describes reports read through the artifact writer; a deployment reads none.
    written["scanners"] = None
    coverage = unit_coverage(
        ACTIVITY,
        stage,
        evaluated.source_digest,
        evaluated.compiled,
        evaluated.run,
        terms.assertions_origin,
        excepted_failures=() if applied is None else applied.excepted_failures,
    )
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    enforcement_mode = terms.enforcement_mode(stage)
    enforced = terms.checks_enforced_in_advisory_mode(ACTIVITY, stage)
    stage_record = StageRecord(
        observed_at=stage_files.observed_at,
        reference_time=evaluated.reference_time,
        execution=evaluated.ran,
        compiled=evaluated.compiled,
        redaction=evaluated.redaction.as_dict(),
        written=written,
        outcome=outcome,
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        approvals=evaluated.approvals,
        commit_review=evaluated.commit_review,
        apply_job_details=None,
        values_known_after_deployment=None,
        postponed_checks=None,
        served_exceptions=None if applied is None else applied.used.model_dump(mode="json"),
        resource_redaction=None,
    ).as_dict(stage)
    record = add_stage(document, stage=stage, stage_record=stage_record, events=evaluated.run.events, evidence=files)
    required = required_assertion_digest or coverage["assertions_required"]["required_assertion_digest"]
    written_run = keep_stage(
        layout,
        stage,
        stage_record=stage_record,
        record=record,
        run=run_record,
        exit_code=outcome_exit_code(outcome),
        enforcement_mode=enforcement_mode,
        required_assertion_digest=required,
    )
    return finish(
        activity=ACTIVITY,
        run=written_run,
        unit=layout.unit,
        outcome=outcome,
        events_path=written["events"]["path"],
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        production=terms.production,
        files=stage_files,
        findings=findings_of(evaluated.run.events, evaluated.compiled),
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )


def layout_of(inputs: DeployInputs) -> OutLayout:
    return OutLayout(inputs.out_dir, inputs.unit)


def write_later_stage(
    inputs: DeployInputs,
    prior: Prior,
    evaluated: Evaluated,
    *,
    run_record: dict[str, Any],
    change_part: dict[str, Any],
    evidence: list[EvidenceEntry],
) -> AssureOutcome:
    """Add a later stage to the record, with ``change_part`` added to its change, and write it."""
    return write_stage(
        inputs,
        evaluated,
        document=with_change(prior.document, **change_part),
        run_record=run_record,
        evidence=evidence,
        required_assertion_digest=first_assertion_digest(prior),
    )
