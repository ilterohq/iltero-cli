"""The plan stage of ``iac check``, offline: read, evaluate, record.

One invocation evaluates one unit's plan against the assertions and writes
the unit's record under ``--out``: the redacted plan as an artifact, every
input the evaluator saw, the modules it ran, every event, the coverage,
the verdict and the partial record. Everything is derived, nothing is
random: the run id from the plan's digest, the record id from the run and
the unit. Where the evaluator cannot run at all, every check owed is
recorded as not evaluated, with the reason, and the record is still
written: the gate fails, the evidence survives.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import local_iac_change_run_id, now_rfc3339_milliseconds
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.artifacts.writer import EvidenceRef, keep_redacted
from iltero.assurance.car.build import EvidenceEntry, add_stage, iac_change_body, start_record
from iltero.assurance.car.checks_only_a_server_decides import checks_only_a_server_decides, gap_only_a_server_fills
from iltero.assurance.car.coverage import compute_coverage, in_order
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.car.record_package import read_record
from iltero.assurance.context.builder import EvaluationRun, PlanEnvelope, plan_contexts, plan_envelope
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.opa_binary import OpaBinary, host_platform, resolve_opa
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import StageRun
from iltero.assurance.iac.context.plan import PlanFacts, plan_facts, redact_plan, saved_plan_file
from iltero.assurance.iac.readings import PlanReading
from iltero.assurance.iac.run.given_names import refuse_names_the_policy_hides
from iltero.assurance.iac.run.kept_scans import Redaction
from iltero.assurance.iac.run.local_exceptions import ExceptionMatcher
from iltero.assurance.iac.run.pinned_scans import CliScan, scan_plan_with_each
from iltero.assurance.iac.run.plan_inputs import PlanStageInputs, installed_scanner, required_tools
from iltero.assurance.iac.run.plan_scanners import (
    ScannerEvidence,
    check_requirements_can_be_met,
    results_not_required,
    scanner_evidence,
)
from iltero.assurance.iac.run.postponed import postponement
from iltero.assurance.iac.run.served_exceptions import applied_served_exceptions
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.explain import stage_word
from iltero.assurance.run.findings import findings_of
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RulePaths, ServedScannerCheckMapping
from iltero.assurance.run.record import check_change_open, open_run
from iltero.assurance.run.stage import (
    AssureOutcome,
    EvaluatorSetup,
    StageFiles,
    evaluate,
    finish,
    keep_stage,
    provenance_of,
    stage_reference_time,
)
from iltero.assurance.run.stage_record import StageRecord
from iltero.assurance.run.stage_scope import check_rules_in_scope, note_rules_for_stages_left_out
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError
from iltero.core.fs import ensure_output_dir, exclusive

STAGE = Stage.PLAN
# The activity this stage belongs to: an infrastructure-as-code change.
ACTIVITY = IAC_CHANGE


@dataclass(frozen=True)
class PlanStage:
    """The stage as it was set up, before anything was evaluated."""

    files: StageFiles
    outcome: PlanReading
    facts: PlanFacts
    compiled: CompiledSet
    envelope: PlanEnvelope
    provenance: RunProvenance
    reference_time: ReferenceTime
    run_record: dict[str, Any]
    evaluator: EvaluatorSetup

    @property
    def layout(self) -> OutLayout:
        return self.files.layout


def _nothing_to_lose(layout: OutLayout) -> None:
    """Refuse to run the plan stage again over a record it would damage.

    Running it again rebuilds the record from this run. That would lose any
    later stage, so the CLI asks for a fresh --out instead.
    """
    if not layout.car_file.exists():
        return
    car, _ = read_record(layout.car_file)
    later = sorted(stage_word(stage.value) for stage in car.stages if stage is not STAGE)
    if later:
        stages = "stage" if len(later) == 1 else "stages"
        raise InvalidInputError(
            f"{layout.car_file}: The record already has its {', '.join(later)} {stages}. Give a new folder with --out."
        )


def _refuse_scanning_without_the_evaluator(inputs: PlanStageInputs, binary: OpaBinary | None) -> None:
    """Stop a stage of a run the server opened that reads scanner reports but has no evaluator, before it keeps a file.

    The record of such a stage names the bundle the server served, and that bundle's key must have signed the scanner
    check mapping. A stage with no evaluator names no bundle, so its record could not be written.
    """
    if binary is None and inputs.origin.terms.served is not None and (inputs.scans or inputs.scanner_requirements):
        raise EvaluatorError(
            "This stage reads scanner reports in a run the server opened, so it requires the pinned evaluator. "
            f"The CLI has no evaluator for {host_platform()}. Install the platform wheel, or set ILTERO_OPA_PATH."
        )


def set_up(inputs: PlanStageInputs) -> PlanStage:
    """Read the plan, redact it, compile the assertions and open the run."""
    layout = OutLayout(inputs.out_dir, inputs.unit)
    _nothing_to_lose(layout)
    observed_at = now_rfc3339_milliseconds()
    refuse_names_the_policy_hides(inputs.policy, source=inputs.source, scope=inputs.scope, unit=inputs.unit)
    outcome = inputs.iac_tool.read_plan(inputs.plan)
    facts = plan_facts(
        outcome,
        inputs.iac_tool,
        inputs.policy,
        digests=inputs.origin.terms.digests,
        saved_plan=saved_plan_file(inputs.saved_plan),
    )
    binary = resolve_opa(inputs.opa_path)
    paths = RulePaths(inputs.assertion_paths, inputs.custom_policy_paths)
    rules = inputs.origin.rules.rules(ACTIVITY, STAGE, binary, paths, inputs.scratch)
    check_rules_in_scope(inputs.stages, rules.stages_with_rules)
    # Said once per run, at its first stage.
    note_rules_for_stages_left_out(inputs.stages, rules.stages_with_rules, rules.stages_with_project_rules)
    compiled = rules.compiled
    environment = inputs.scope.environment.name if inputs.scope.environment is not None else None
    run = open_run(
        layout,
        run_identity=inputs.origin.terms.run_identity(local_iac_change_run_id(facts.digest.value)),
        content_digest=facts.digest.value,
        environment=environment,
        started_at=observed_at,
        stages=inputs.stages,
        units_file=inputs.units_file,
    )
    check_change_open(run, layout)
    run_id = run["run"]["id"]
    reference_time = stage_reference_time(inputs.origin.terms.served, observed_at)
    envelope = plan_envelope(
        facts,
        run=EvaluationRun(run_id, ACTIVITY.name, observed_at),
        reference_time=reference_time,
        scope=inputs.scope,
        source=inputs.source,
        unit=inputs.unit,
        rules=compiled.assertions,
    )
    provenance = provenance_of(
        run_id=run_id,
        unit=inputs.unit,
        activity=ACTIVITY.name,
        source_commit=inputs.source.commit.sha,
        checked_content=facts.digest.checked(),
        executor=inputs.executor,
        observed_at=observed_at,
        served_by=None,
    )
    return PlanStage(
        files=StageFiles(layout, STAGE, observed_at),
        outcome=outcome,
        facts=facts,
        compiled=compiled,
        envelope=envelope,
        provenance=provenance,
        reference_time=reference_time,
        run_record=run,
        evaluator=EvaluatorSetup(binary, inputs.sandbox, inputs.scratch, inputs.scratch_dir, inputs.origin.rules),
    )


@dataclass(frozen=True)
class PlanRun:
    """The stage as evaluated: the run, what ran it, the kept plan, and what was kept for its scanner reports."""

    run: StageRun
    ran: dict[str, Any]
    plan: EvidenceRef
    scanners: ScannerEvidence | None


def evaluate_plan(inputs: PlanStageInputs, stage: PlanStage) -> PlanRun:
    """Keep the plan and any scanner reports, then evaluate every check over the plan's subjects.

    The scanners the run requires are checked first. The plan is kept next, because scanner results are read against it.
    """
    served_mapping = _served_mapping(inputs)
    _refuse_scanning_without_the_evaluator(inputs, stage.evaluator.binary)
    check_requirements_can_be_met(
        inputs.scanner_requirements, stage.compiled.assertions, inputs.scanner_check_mapping, served_mapping
    )
    # The plan was redacted once, when its facts were read. The record keeps that same copy.
    kept = keep_redacted_plan(
        stage.facts.kept_copy,
        stage.outcome,
        stage.facts.iac_tool,
        inputs.plan,
        stage.layout,
        source_digest=inputs.origin.terms.digests.given_file(stage.outcome.source_digest),
    )
    scanners = scanner_evidence(
        stage.files,
        stage.provenance,
        scans=inputs.scans,
        cli_scans=lambda: _pinned_scans(inputs, stage),
        requirements=inputs.scanner_requirements,
        requirement_sources=inputs.requirement_sources,
        project_mapping=inputs.scanner_check_mapping,
        served_mapping=served_mapping,
        exceptions=_matcher(inputs, stage),
        plan_of=lambda: inputs.iac_tool.scanner_plan(kept.digest, json.loads(kept.path.read_bytes())),
        redacted_plan=stage.files.artifact_entry(kept).path,
        redaction=Redaction(inputs.policy, stage.outcome.sensitive_values, inputs.origin.terms.digests),
        assertions=stage.compiled.assertions,
    )
    contexts_of = partial(plan_contexts, envelope=stage.envelope)
    run, ran = evaluate(
        STAGE, stage.compiled, contexts_of, stage.provenance, stage.evaluator, extra=scanners, settling=None
    )
    return PlanRun(run, ran, kept, scanners)


def _pinned_scans(inputs: PlanStageInputs, stage: PlanStage) -> tuple[CliScan, ...]:
    """Run the pinned scanners the run requires on the plan file the stage read. None in a run that runs none."""
    cache = inputs.scanner_cache
    if cache is None:
        return ()
    return scan_plan_with_each(
        required_tools(inputs.scanner_requirements),
        lambda tool: installed_scanner(tool, cache),
        plan_file=inputs.plan,
        plan_digest=stage.outcome.source_digest,
        scratch=inputs.scratch,
    )


def _matcher(inputs: PlanStageInputs, stage: PlanStage) -> ExceptionMatcher | None:
    """What finds the project's exception a suppressed result rests on, in this run's environment, at the stage's
    reference time."""
    if inputs.local_exceptions is None:
        return None
    environment = inputs.scope.environment.name if inputs.scope.environment is not None else None
    return ExceptionMatcher(
        inputs.local_exceptions, environment, stage.reference_time.value, inputs.iac_tool.subject_scheme
    )


def _served_mapping(inputs: PlanStageInputs) -> ServedScannerCheckMapping | None:
    """The scanner check mapping the server served, in a run it opened; ``None`` in a local run.

    A stage of a run the server opened reads scanner reports only with the served mapping, never with the one the CLI
    ships, so it stops when it has reports or required scanners but no served mapping.
    """
    served = inputs.origin.terms.served
    if served is None:
        return None
    if served.scanner_check_mapping is None and (inputs.scans or inputs.scanner_requirements):
        raise IntegrityError("This stage reads scanner reports, but the server sent it no scanner check mapping.")
    return served.scanner_check_mapping


def keep_plan(
    outcome: PlanReading,
    iac_tool: IacTool,
    source: Path,
    policy: RedactionPolicy,
    layout: OutLayout,
    *,
    source_digest: str | None,
) -> EvidenceRef:
    """Save the plan as ``iac_tool`` wrote it, after redaction, with the unit's other artifacts."""
    redacted = redact_plan(outcome, policy, what=str(source))
    return keep_redacted_plan(redacted, outcome, iac_tool, source, layout, source_digest=source_digest)


def keep_redacted_plan(
    redacted: Redacted,
    outcome: PlanReading,
    iac_tool: IacTool,
    source: Path,
    layout: OutLayout,
    *,
    source_digest: str | None,
) -> EvidenceRef:
    """Save ``redacted``, the plan ``iac_tool`` wrote at ``source``, already redacted, with the unit's artifacts.
    ``source_digest`` is how the run names the plan file as given."""
    return keep_redacted(
        redacted,
        source=source,
        source_digest=source_digest,
        collector=iac_tool.plan_collector,
        out_dir=layout.unit_dir,
    )


def _retain(
    inputs: PlanStageInputs, stage: PlanStage, evaluated: PlanRun
) -> tuple[list[EvidenceEntry], dict[str, Any]]:
    """Write everything the record keeps, and return the register and where the stage's own files went."""
    files = stage.files
    run = evaluated.run
    artifact = evaluated.plan
    # The redacted plan every input was cut from; its digest is the one the record names for them.
    facts = files.document(
        ensure_output_dir(stage.layout.stage_dir(STAGE)), stage.facts.tree, stage.facts.context_digest, inputs.policy
    )
    evidence = [
        files.artifact_entry(artifact),
        facts,
        *files.contexts(run.contexts, inputs.policy),
        *files.served_bundle(inputs.origin.rules.kept_bundle()),
        files.redaction_policy(inputs.policy),
    ]
    rules_and_events, written = files.rules_and_events(stage.compiled, run)
    evidence.extend(rules_and_events)
    scanners = evaluated.scanners
    # Null when the run was given no scanner report: the record says so rather than leaving the reader to guess.
    written["scanners"] = None if scanners is None else scanners.as_dict()
    evidence.extend([] if scanners is None else scanners.entries)
    return evidence, written


def _record(
    inputs: PlanStageInputs,
    stage: PlanStage,
    run: StageRun,
    ran: dict[str, Any],
    evidence: list[EvidenceEntry],
    written: dict[str, Any],
    scanners: ScannerEvidence | None,
) -> AssureOutcome:
    """Compute the coverage and the verdict and write the record; returns what the process should exit with."""
    terms = inputs.origin.terms
    applied = applied_served_exceptions(stage.files, terms.served, run.events, at=stage.reference_time.value)
    if applied is not None:
        evidence.append(applied.entry)
    coverage = compute_coverage(
        stage.facts,
        stage.envelope.index,
        stage.compiled,
        run,
        terms.assertions_origin,
        scanner_requirements=inputs.scanner_requirements,
        excepted_failures=() if applied is None else applied.excepted_failures,
        scanner_results_not_required=results_not_required(
            stage.compiled.assertions, run.events, inputs.scanner_requirements, scanners
        ),
    )
    postponed = postponement(
        inputs.values_known_after_deployment,
        activity=ACTIVITY,
        compiled=stage.compiled.assertions,
        events=run.events,
        expected_stages=frozenset(inputs.stages.expected),
    )
    only_a_server_decides = checks_only_a_server_decides(
        map(AssuranceEvent.model_validate, run.events),
        opened_by=stage.run_record["run"]["opened_by"],
        stage=STAGE,
        scanner_requirements=inputs.scanner_requirements,
    )
    coverage["gaps"] = in_order([*coverage["gaps"], *postponed.gap, *gap_only_a_server_fills(only_a_server_decides)])
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    enforcement_mode = terms.enforcement_mode(STAGE)
    enforced = terms.checks_enforced_in_advisory_mode(ACTIVITY, STAGE)
    stage_record = StageRecord(
        observed_at=stage.files.observed_at,
        reference_time=stage.reference_time,
        execution=ran,
        compiled=stage.compiled,
        redaction=stage.facts.observation.report.as_dict(),
        written=written,
        outcome=outcome,
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        # This stage reads nothing from the server's reply, so its checks read no approval.
        approvals=None,
        commit_review=None,
        apply_job_details=None,
        values_known_after_deployment=postponed.setting,
        postponed_checks=postponed.listed,
        served_exceptions=None if applied is None else applied.used.model_dump(mode="json"),
        resource_redaction=None,
    ).as_dict(STAGE)
    scoped = inputs.scope.environment
    environment = None if scoped is None else scoped.name
    subject = {
        "kind": "change",
        # The record names whether its environment is production exactly as every input of the run does.
        "environment": None if scoped is None else scoped.model_dump(mode="json", by_alias=True),
        "unit": inputs.unit,
        "project_directory": inputs.project_directory,
        "project_tree": inputs.project_tree,
        "source": inputs.source.model_dump(mode="json"),
    }
    car = add_stage(
        start_record(
            run=stage.run_record,
            unit=inputs.unit,
            subject=subject,
            change=iac_change_body(stage.facts, inputs.unit, environment),
            redaction_policy=inputs.policy,
        ),
        stage=STAGE,
        stage_record=stage_record,
        events=run.events,
        evidence=evidence,
    )
    run_record = keep_stage(
        stage.layout,
        STAGE,
        stage_record=stage_record,
        record=car,
        run=stage.run_record,
        exit_code=outcome_exit_code(outcome),
        enforcement_mode=enforcement_mode,
        required_assertion_digest=coverage["assertions_required"]["required_assertion_digest"],
    )
    return finish(
        activity=ACTIVITY,
        run=run_record,
        unit=inputs.unit,
        outcome=outcome,
        events_path=written["events"]["path"],
        enforcement_mode=enforcement_mode,
        checks_enforced_in_advisory_mode=enforced,
        production=terms.production,
        files=stage.files,
        findings=findings_of(run.events, stage.compiled),
        problem=None,
        waiver=None,
        checks_only_a_server_decides=only_a_server_decides,
    )


def assure_plan(inputs: PlanStageInputs) -> AssureOutcome:
    """Run the plan stage for one unit and write its record.

    The run's record and the unit's record are locked while the stage runs.
    """
    layout = OutLayout(inputs.out_dir, inputs.unit)
    ensure_output_dir(layout.unit_dir)
    # The run's record is shared by every unit of the run.
    with exclusive(layout.run_file), exclusive(layout.car_file):
        stage = set_up(inputs)
        evaluated = evaluate_plan(inputs, stage)
        evidence, written = _retain(inputs, stage, evaluated)
        return _record(inputs, stage, evaluated.run, evaluated.ran, evidence, written, evaluated.scanners)
