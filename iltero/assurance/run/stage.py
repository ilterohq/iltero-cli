"""What every stage of ``iac check`` does the same way: evaluate, keep the files, and say what happened.

A stage reads its own inputs and builds its own evaluation inputs; from
there the steps are shared. The evaluator runs every assertion of the stage
over the inputs built for it, or, where there is no evaluator, every check
owed is recorded as not evaluated with the reason. Every file the record
keeps is written under the unit's directory and registered by its digest.
The stage's record carries its own count and verdict, and the summary says
what the process exits with.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import CANONICALIZATION, canonical_bytes, digest
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.checked_content import CheckedContent
from iltero_schemas.models.common.event import Executor, ServedBy
from iltero_schemas.models.common.evidence_status import NO_ASSERTION_DETAIL, NO_ASSERTION_REASON
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.artifacts.writer import EvidenceRef, artifact_name
from iltero.assurance.car.build import EvidenceEntry, checked_record
from iltero.assurance.car.change import checked_content_of
from iltero.assurance.car.checks_only_a_server_decides import CheckOnlyAServerDecides
from iltero.assurance.car.coverage import counts_from_the_gaps
from iltero.assurance.car.exit_code import outcome_exit_code
from iltero.assurance.car.record_package import refuse_what_no_stage_reads
from iltero.assurance.context.builder import RedactedContext
from iltero.assurance.evaluation.compile import CompiledSet, write_compiled
from iltero.assurance.evaluation.evaluator import OpaAssertionEvaluator, Sandbox
from iltero.assurance.evaluation.opa_binary import OpaBinary, host_platform
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.evaluation.runner import ContextsOf, ExtraEvents, Settling, StageRun, evaluate_stage, unevaluated
from iltero.assurance.events.sink import write_events
from iltero.assurance.given import GivenFile
from iltero.assurance.run.enforcement import waived_code
from iltero.assurance.run.findings import Finding
from iltero.assurance.run.layout import REDACTION_POLICY_FILE, SERVED_BUNDLE_FILE, OutLayout
from iltero.assurance.run.origin import RuleSource, ServedRun
from iltero.assurance.run.record import record_stage, write_record, write_stage_record, write_summary, write_unit_record
from iltero.assurance.run.result import step_outcome
from iltero.core.exit_codes import ExitCode, highest
from iltero.core.fs import atomic_write_private, ensure_output_dir
from iltero.version import __version__

REGO_MEDIA_TYPE = "application/vnd.iltero.rego"
JSON_MEDIA_TYPE = "application/json"
YAML_MEDIA_TYPE = "application/yaml"
BUNDLE_MEDIA_TYPE = "application/vnd.openpolicyagent.bundle"
MEDIA_TYPES = {".rego": REGO_MEDIA_TYPE, ".yaml": YAML_MEDIA_TYPE, ".yml": YAML_MEDIA_TYPE}
# Why no check could be evaluated: the platform wheel carries the evaluator, a plain wheel does not.
NO_EVALUATOR = "no_evaluator_available"


def runner_time(observed_at: str) -> ReferenceTime:
    """The time every check of the stage is judged at: the runner's clock when the stage started."""
    return ReferenceTime(value=observed_at, source="runner_clock")


def stage_reference_time(served: ServedRun | None, observed_at: str) -> ReferenceTime:
    """A stage's reference time. A run the server opened takes it from the server, so a time-bound decision, such as
    whether a served exception is in force, uses the server's clock, not the runner's. A local run uses the time it
    observed."""
    if served is None:
        return runner_time(observed_at)
    return ReferenceTime(value=served.server_time, source="server")


def provenance_of(
    *,
    run_id: str,
    unit: str,
    activity: ActivityName,
    source_commit: str,
    checked_content: CheckedContent,
    executor: Executor,
    observed_at: str,
    served_by: ServedBy | None,
) -> RunProvenance:
    """What every event of a stage says produced it. No stage checks a CI context file yet.

    ``served_by`` says who served the parts the stage read, at a stage that reads them; ``None`` at any other.
    """
    return RunProvenance(
        run_id=run_id,
        unit=unit,
        activity=activity,
        source_commit=source_commit,
        checked_content=checked_content,
        executor=executor,
        observed_at=observed_at,
        served_by=served_by,
    )


@dataclass(frozen=True)
class StageProblem:
    """A problem found once the stage was recorded. The record keeps the stage, and the process exits with the code."""

    exit_code: ExitCode
    message: str


@dataclass(frozen=True)
class AssureOutcome:
    """What the stage produced: the code the process exits with, and the summary as the record holds it."""

    exit_code: ExitCode
    summary: dict[str, Any]
    # Where the summary was written. It lists every finding, also those the terminal leaves out.
    summary_file: Path
    # A problem found once the stage was recorded. ``None`` when there is none.
    problem: StageProblem | None
    # Why a failed check did not fail the step, as the project asked; ``None`` when nothing was waived.
    waived: str | None


@dataclass(frozen=True)
class EvaluatorSetup:
    """Where a stage's checks are evaluated: the evaluator, if there is one, and the limits it runs under."""

    binary: OpaBinary | None
    sandbox: Sandbox
    scratch: Path
    scratch_dir: Path
    # Where the run's rules come from: it decides which bundle the evaluator takes its modules from.
    rules: RuleSource


def evaluate(
    stage: Stage,
    compiled: CompiledSet,
    contexts_of: ContextsOf,
    provenance: RunProvenance,
    where: EvaluatorSetup,
    *,
    extra: ExtraEvents | None,
    settling: Settling | None,
) -> tuple[StageRun, dict[str, Any]]:
    """Evaluate every check of the stage, or record that nothing could; returns the run and what ran it.

    ``extra`` gives the results something else decided, such as a scanner, for each assertion. ``settling`` gives
    the checks an earlier stage postponed, which this stage evaluates again.
    """
    loaded = compiled if settling is None else settling.with_owed(compiled)
    if not loaded.assertions and where.rules.kept_bundle() is None:
        # A stage with no assertion of its own to evaluate has no bundle to build, so no evaluator runs. Its record
        # says so, and it never passes. A bundle the server signed is still loaded, so the record names it.
        detail = NO_ASSERTION_DETAIL
        ran: dict[str, Any] = {"evaluator": None, "bundle": None, "reason": NO_ASSERTION_REASON, "detail": detail}
        return (
            unevaluated(stage, compiled, contexts_of, provenance, detail=detail, extra=extra, settling=settling),
            ran,
        )
    binary = where.binary
    if binary is None:
        detail = f"no evaluator for {host_platform()}: install the platform wheel, or set ILTERO_OPA_PATH"
        ran = {"evaluator": None, "bundle": None, "reason": NO_EVALUATOR, "detail": detail}
        return (
            unevaluated(stage, compiled, contexts_of, provenance, detail=detail, extra=extra, settling=settling),
            ran,
        )
    bundle = where.rules.bundle(loaded, binary, work_dir=where.scratch / "bundle", base=where.scratch_dir)
    evaluator = OpaAssertionEvaluator(binary, where.sandbox, work_dir=where.scratch / "eval", base=where.scratch_dir)
    run = evaluate_stage(
        stage, compiled, bundle, binary, evaluator, contexts_of, provenance, extra=extra, settling=settling
    )
    ran = {
        "evaluator": {"engine": "opa", "version": binary.version, "digest": binary.digest},
        "bundle": bundle.stage_block(),
        "reason": None,
        "detail": None,
    }
    return run, ran


def _me() -> dict[str, str]:
    return {"tool": "iltero", "version": __version__}


@dataclass(frozen=True)
class StageFiles:
    """Writes the files one stage keeps, and the register line for each, dated when the stage observed.

    A register line is one entry in the record's evidence list (``evidence_refs``):
    a file the record cites, by its name, path and digest.
    """

    layout: OutLayout
    stage: Stage
    observed_at: str

    def entry(self, path: Path, media_type: str) -> EvidenceEntry:
        """Return the register line for a file the run wrote. The line names the file by its file name."""
        return self._entry(path, media_type, path.name)

    def own_entry(self, path: Path, media_type: str) -> EvidenceEntry:
        """Return the register line for a file every stage writes under the same name.

        The line names the file by its stage and its file name, such as
        ``plan/events.json``, so the names of two stages' files never clash.
        """
        return self._entry(path, media_type, f"{self.stage.value}/{path.name}")

    def note_entry(self, path: Path, policy: RedactionPolicy) -> EvidenceEntry:
        """Return the register line for a note an earlier attempt left. It is named ``refused-attempts/<file name>``.

        The note's text was masked under ``policy``, the record's one redaction policy, so the line names it.
        """
        entry = self._entry(path, JSON_MEDIA_TYPE, f"refused-attempts/{path.name}")
        return dataclasses.replace(entry, redaction_policy=policy.identity())

    def _entry(self, path: Path, media_type: str, ref_id: str) -> EvidenceEntry:
        data = path.read_bytes()
        return EvidenceEntry(
            ref_id=ref_id,
            media_type=media_type,
            digest=digest(data),
            size_bytes=len(data),
            path=self.layout.relative(path),
            collected_at=self.observed_at,
            collector=_me(),
        )

    def keep_given(self, path: Path, data: bytes, media_type: str, ref_id: str) -> EvidenceEntry:
        """Write ``data`` at ``path``, and return its register line named ``ref_id``. ``data`` is a file the pipeline
        gave, byte for byte, or a document the CLI made from one, such as its canonical copy of a scan report.

        The directory above ``path`` is created already (``ensure_output_dir``).
        """
        atomic_write_private(path, data, durable=True)
        return EvidenceEntry(
            ref_id=ref_id,
            media_type=media_type,
            digest=digest(data),
            size_bytes=len(data),
            path=self.layout.relative(path),
            collected_at=self.observed_at,
            collector=_me(),
        )

    def keep_redacted(
        self, path: Path, tree: Any, given: GivenFile, policy: RedactionPolicy, *, given_digest: str | None
    ) -> EvidenceEntry:
        """Write a JSON file the pipeline gave, as ``policy`` redacted it, at ``path``, and return its register line.

        The line is named by the stage and the file name, such as ``post_verify/pods.json``. It also names the file
        the pipeline gave, by its name and by ``given_digest``, the form the run names it by, and the policy that
        redacted it.
        """
        data = canonical_bytes(tree)
        atomic_write_private(path, data, durable=True)
        return EvidenceEntry(
            ref_id=f"{self.stage.value}/{path.name}",
            media_type=JSON_MEDIA_TYPE,
            digest=digest(data),
            size_bytes=len(data),
            path=self.layout.relative(path),
            collected_at=self.observed_at,
            collector=_me(),
            source={"digest": given_digest, "name": given.path.name},
            canonicalization=CANONICALIZATION,
            redaction_policy=policy.identity(),
        )

    def role_entry(self, ref: EvidenceRef, role: str) -> EvidenceEntry:
        """Return the register line of a stored tool output, named by its role, e.g. ``post_deploy/applied-plan``."""
        return dataclasses.replace(self.artifact_entry(ref), ref_id=f"{self.stage.value}/{role}")

    def artifact_entry(self, ref: EvidenceRef) -> EvidenceEntry:
        """The register line of a tool's output the artifact writer stored, redacted."""
        return EvidenceEntry(
            ref_id=ref.ref_id,
            media_type=ref.media_type,
            digest=ref.digest,
            size_bytes=ref.size,
            path=self.layout.relative(ref.path),
            collected_at=self.observed_at,
            collector={"tool": ref.collector, "version": ref.collector_version},
            source=ref.source,
            canonicalization=ref.canonicalization,
            redaction_policy=dict(ref.redaction["policy"]),
        )

    def document(
        self, directory: Path, document: dict[str, Any], document_digest: str, policy: RedactionPolicy
    ) -> EvidenceEntry:
        """Write a redacted JSON document the record names by its digest, under a name made from that digest.

        ``directory`` is created already (``ensure_output_dir``). ``policy`` is the redaction policy the document
        was redacted under, and its register line names it.
        """
        data = canonical_bytes(document)
        path = directory / artifact_name(document_digest)
        refuse_what_no_stage_reads(path.name, data)
        atomic_write_private(path, data, durable=True)
        return EvidenceEntry(
            ref_id=path.name,
            media_type=JSON_MEDIA_TYPE,
            digest=document_digest,
            size_bytes=len(data),
            path=self.layout.relative(path),
            collected_at=self.observed_at,
            collector=_me(),
            redaction_policy=policy.identity(),
        )

    def redaction_policy(self, policy: RedactionPolicy) -> EvidenceEntry:
        """Keep the redaction policy itself, so a reader sees what it hides and can recompute its digest.

        The file is the policy's canonical form, so its digest is the policy digest every stage and redacted
        file names. No redaction touched it.
        """
        path = ensure_output_dir(self.layout.stage_dir(self.stage)) / REDACTION_POLICY_FILE
        atomic_write_private(path, canonical_bytes(policy.as_dict()), durable=True)
        return self.own_entry(path, JSON_MEDIA_TYPE)

    def served_bundle(self, data: bytes | None) -> list[EvidenceEntry]:
        """Keep the bundle a server served, so a reader can evaluate exactly what ran. Nothing when none was served."""
        if data is None:
            return []
        path = ensure_output_dir(self.layout.stage_dir(self.stage)) / SERVED_BUNDLE_FILE
        atomic_write_private(path, data, durable=True)
        return [self.own_entry(path, BUNDLE_MEDIA_TYPE)]

    def contexts(self, contexts: list[RedactedContext], policy: RedactionPolicy) -> list[EvidenceEntry]:
        """Write every input the evaluator saw, named by its digest. ``policy`` redacted them."""
        directory = ensure_output_dir(self.layout.contexts_dir(self.stage))
        return [self.document(directory, context.document, context.digest, policy) for context in contexts]

    def rules(self, compiled: CompiledSet) -> tuple[list[EvidenceEntry], dict[str, Any]]:
        """Write the stage's rules; returns their register lines and the part of the record that points at them."""
        stage_dir = self.layout.stage_dir(self.stage)
        # ``write_compiled`` returns the index it wrote last; a reader finds every assertion through it.
        *compiled_files, index_file = write_compiled(compiled, stage_dir)
        evidence = [self.entry(path, MEDIA_TYPES.get(path.suffix, JSON_MEDIA_TYPE)) for path in compiled_files]
        index_entry = self.own_entry(index_file, JSON_MEDIA_TYPE)
        evidence.append(index_entry)
        # The index of what was compiled, so a reader finds every assertion without walking the directory.
        written = {
            "assertions": {"index": index_entry.path, "digest": index_entry.digest, "count": len(compiled.assertions)}
        }
        return evidence, written

    def events(self, run: StageRun) -> tuple[EvidenceEntry, dict[str, Any]]:
        """Write the stage's events; returns their register line and where the stage record points."""
        events_file = write_events(self.layout.stage_dir(self.stage), run.events)
        # The events file is the canonical form of the stage's events, and its line says so.
        entry = dataclasses.replace(
            self.own_entry(events_file.path, JSON_MEDIA_TYPE), canonicalization=CANONICALIZATION
        )
        written = {
            "path": self.layout.relative(events_file.path),
            "digest": events_file.digest,
            "count": events_file.count,
        }
        return entry, written

    def rules_and_events(self, compiled: CompiledSet, run: StageRun) -> tuple[list[EvidenceEntry], dict[str, Any]]:
        """Write the stage's rules and events; returns their register lines and where the stage record points."""
        evidence, written = self.rules(compiled)
        events_entry, events_written = self.events(run)
        return [*evidence, events_entry], {"events": events_written, **written}


def keep_stage(
    layout: OutLayout,
    stage: Stage,
    *,
    stage_record: dict[str, Any],
    record: dict[str, Any],
    run: dict[str, Any],
    exit_code: ExitCode,
    enforcement_mode: str,
    required_assertion_digest: str,
) -> dict[str, Any]:
    """Write what a stage produced, after checking the record. Every stage writes in this one order.

    The order is: the stage's ``stage.json``, the unit's record ``car.json``,
    the run's ``run.json``, then the unit's ``unit.json``. Returns the run's
    ``run.json`` as written. ``required_assertion_digest`` is the digest
    of the assertion set of the record's first stage, which the unit's ``unit.json`` names.
    """
    checked = checked_record(record, layout.car_file)
    write_stage_record(layout, stage, stage_record)
    write_record(layout, checked)
    content = checked_content_of(checked)
    written = record_stage(
        run, layout, stage, content_digest=content.digest, exit_code=exit_code, enforcement_mode=enforcement_mode
    )
    write_unit_record(
        layout,
        {
            "unit": layout.unit,
            **content.unit_entry,
            "required_assertion_digest": required_assertion_digest,
            "stages": list(checked["stages"]),
        },
    )
    return written


def finish(
    *,
    activity: Activity,
    run: dict[str, Any],
    unit: str,
    outcome: dict[str, Any],
    events_path: str | None,
    enforcement_mode: str,
    checks_enforced_in_advisory_mode: Collection[str] | None,
    production: bool | None,
    files: StageFiles,
    findings: list[Finding],
    problem: StageProblem | None,
    waiver: str | None,
    checks_only_a_server_decides: Sequence[CheckOnlyAServerDecides],
    also_say: Mapping[str, Any] | None = None,
) -> AssureOutcome:
    """Write the summary and return what the process exits with: the stage's own verdict, waived only where allowed.

    ``activity`` is the stage's activity. ``run`` is the run's ``run.json`` as written.
    ``checks_enforced_in_advisory_mode`` are the checks the stage enforces even in advisory mode; ``None`` after the
    deployment. ``production`` is whether the server classified the environment as production; ``None`` for a local run.
    ``problem`` is one found once the stage was recorded. The process exits with the code that ranks higher.

    ``waiver`` says why a failed check need not fail the step, when the project asked so. It applies only to a stage
    whose exit code is a failed check. ``checks_only_a_server_decides`` are the ones a local plan stage left open.

    The summary keeps the stage's own verdict and evidence status as the record holds them. Beside them it gives the
    step's worded outcome and the code the process exits with, before any store or upload that follows. ``also_say``
    adds what only the caller knows, or replaces a value, before the summary is first written.
    """
    verdict = outcome_exit_code(outcome)
    exit_code = waived_code(
        files.stage,
        enforcement_mode,
        verdict,
        ((finding.assertion_id, finding.status) for finding in findings),
        checks_enforced_in_advisory_mode or (),
    )
    waived = waiver if waiver is not None and exit_code is ExitCode.ASSERTION_FAILED else None
    step_code = ExitCode.OK if waived is not None else exit_code
    process_code = step_code if problem is None else highest([step_code, problem.exit_code])
    coverage = outcome["coverage"]
    layout = files.layout
    written = {
        "run": run["run"],
        "environment": run["environment"],
        "unit": unit,
        "stage": files.stage.value,
        "verdict": outcome["verdict"],
        "evidence_status": outcome["evidence_status"],
        "outcome": step_outcome(
            outcome["verdict"]["value"],
            outcome["verdict"]["reason"],
            outcome["evidence_status"]["value"],
            step_passes=step_code is ExitCode.OK,
            waived=waived is not None,
            problem=problem is not None,
        ),
        "exit_code": int(process_code),
        "enforcement_mode": enforcement_mode,
        "checks_enforced_in_advisory_mode": (
            None if checks_enforced_in_advisory_mode is None else sorted(checks_enforced_in_advisory_mode)
        ),
        "production": production,
        "status_counts": coverage["status_counts"],
        # The failed checks counted above that an exception the server served covers in full.
        "failed_checks_excepted": coverage["failed_checks_excepted"],
        # Whether the stage applied the exceptions the server served it: only at the stage its activity applies them
        # at, in a run the server opened.
        "served_exceptions_applied": run["run"]["opened_by"] == "server"
        and activity.stage_that_applies_served_exceptions is files.stage,
        "evaluations": coverage["evaluations"],
        **counts_from_the_gaps(coverage),
        "checks_only_a_server_decides": [check.as_dict() for check in checks_only_a_server_decides],
        "subjects_in_scope": coverage["subjects_in_scope"]["value"],
        "subjects_evaluated": coverage["subjects_evaluated"],
        "assertions_required": coverage["assertions_required"]["value"],
        "record": layout.relative(layout.car_file),
        "events": events_path,
        "findings": [finding.as_dict() for finding in findings],
        "problem": None if problem is None else problem.message,
        "waived": waived,
        **(also_say or {}),
    }
    summary_file = layout.summary_file(files.stage)
    write_summary(layout, files.stage, written)
    return AssureOutcome(process_code, written, summary_file, problem, waived)
