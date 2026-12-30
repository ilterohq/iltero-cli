"""What post-deploy is given, and the checks that can stop it before it evaluates anything.

Every check here runs before any evaluation. When one fails, post-deploy
stops and the record stays as it was. Some checks also leave a note in the
unit's ``refused-attempts/`` folder, so the refusal itself is kept as evidence.

Messages can name resources by their address. If the redaction
policy hides an address in the applied plan, the CLI replaces it with
``[hidden address]`` before the message is shown or written to a note.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, NoReturn

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.iac.deployment import Apply
from iltero_schemas.models.iac.markers import OutcomeUnknown
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.car.change import iac_change
from iltero.assurance.evaluation.evaluator import Sandbox
from iltero.assurance.iac.context.deployment import addresses_in, hidden_addresses
from iltero.assurance.iac.context.plan import PlanFacts, plan_facts, saved_plan_file
from iltero.assurance.iac.options import IacOptions, post_verify_options, required_plan
from iltero.assurance.iac.readings import (
    ApplyReading,
    DeploymentReading,
    DigestedState,
    PlanDigest,
    PlanReading,
    StateReading,
)
from iltero.assurance.iac.run.notes import NotedFile, NoteFacts, write_refused, write_unbound
from iltero.assurance.iac.state_digest import digested
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.run.attribution import executor_of
from iltero.assurance.run.digest_rule import DigestRule
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RunOrigin
from iltero.assurance.run.prior import Prior
from iltero.assurance.run.record import units_file_record
from iltero.assurance.run.request import AssureRequest, refuse_unused
from iltero.assurance.run.stage_scope import StageScope, stage_scope_of
from iltero.config.units import project_units
from iltero.core.exceptions import InvalidInputError, RecordNotSavedError, SourceNotIdentifiedError, UsageError

STAGE = Stage.POST_DEPLOY
# What replaces an address the redaction policy hides, in every message.
HIDDEN_ADDRESS = "[hidden address]"
# The checks that write a refusal note, by the id the note gives them.
FILES_DISAGREE = "files_disagree"
# What to do when the files do not agree. A mismatch can be a mix-up of files or a real change.
FILES_DISAGREE_ADVICE = (
    "Check that the plan, the log and the state are from one apply. If they are, find out what else changed the "
    "resources."
)
# In a local run, the CLI cannot redact the state, so the record cannot name it by its digest.
STATE_NOT_NAMED = "state_not_named"
NO_APPLY_START = "apply_start_unknown"
PLAN_AFTER_APPLY = "plan_after_apply"
REPLAN_AFTER_APPLY = "replan_after_apply"
HIDDEN_BY_POLICY = "hidden_by_policy"


@dataclass(frozen=True)
class PostDeployInputs:
    """Everything the post-deploy stage needs. The command fills it in; the stage never reads options itself."""

    applied_plan: Path
    saved_plan: Path | None
    apply_log: Path
    # ``None`` when the pipeline says the IaC tool could not read the state after the apply.
    state: Path | None
    # The IaC tool that wrote the applied plan, the apply log and the state.
    iac_tool: IacTool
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
    # Which stages the project declares now; it must be the scope the run was started with.
    stages: StageScope
    # The units file the project declares, as the run records it; ``None`` without one.
    units_file: dict[str, Any] | None
    # Who opened the run.
    origin: RunOrigin


def post_deploy_inputs(request: AssureRequest, iac: IacOptions) -> PostDeployInputs:
    """Build the stage's inputs from the options. Refuse an option that has no meaning at this stage."""
    unused = {
        "--advisory": request.advisory,
        "--scanner/--scanner-report": request.scans,
        "--scanner-check-mapping": iac.scanner_check_mapping,
        "--require-scanner": iac.scanners_required_by_option,
        "--local-exceptions": iac.local_exceptions,
        **post_verify_options(iac),
    }
    refuse_unused(STAGE, unused)
    if iac.apply_log is None:
        raise UsageError("The post-deploy stage requires --apply-log.")
    if (iac.state is not None) == iac.state_unreadable:
        raise UsageError(
            "The post-deploy stage requires exactly one of --state and --state-unreadable. Give --state-unreadable "
            "only when the IaC tool could not read the state after the apply, or could not save it."
        )
    config = request.config
    # The binding check is built in, so a project does not need its own post-deploy assertions.
    paths = request.origin.rules.paths(request.rule_options, required=False)
    return PostDeployInputs(
        applied_plan=required_plan(STAGE, iac.plan),
        saved_plan=iac.saved_plan,
        apply_log=iac.apply_log,
        state=iac.state,
        iac_tool=iac.tool,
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
        stages=request.origin.terms.stage_scope(stage_scope_of(config, iac.tool.name)),
        units_file=units_file_record(project_units(config)),
        origin=request.origin,
    )


@dataclass(frozen=True)
class Applied:
    """The files as read, and what the apply did according to them."""

    # The IaC tool that read the files.
    iac_tool: IacTool
    plan: PlanReading
    # The applied plan after redaction.
    facts: PlanFacts
    log: ApplyReading
    # ``None`` when the state after the apply was not read. Otherwise the state, with the digest the record names it by.
    state: DigestedState | None
    reading: DeploymentReading
    # The addresses the redaction policy hides in the applied plan.
    hidden: frozenset[str]
    # What a note about this attempt says, whatever stops it.
    notes: NoteFacts

    @property
    def sensitive_values(self) -> tuple[str, ...]:
        """Every string the applied plan or the state after the apply marks sensitive.

        Only the state holds a secret made during the apply, such as a generated password.
        """
        return self.plan.sensitive_values + (() if self.state is None else self.state.reading.sensitive_values)


def mask(message: str, hidden: frozenset[str]) -> str:
    """Replace every address in ``hidden`` with a mark, longest first, so no part of one is left.

    This matches an address only as plain text. Every message here writes an
    address as it is (``f"{address}: ..."``), never quoted with ``!r``.
    """
    for address in sorted(hidden, key=len, reverse=True):
        message = message.replace(address, HIDDEN_ADDRESS)
    return message


@contextmanager
def _refusing(layout: OutLayout, notes: NoteFacts, hidden: frozenset[str], check: str) -> Iterator[None]:
    """If a check refuses, write a note that names it, and stop. The record is not changed."""
    try:
        yield
    except InvalidInputError as exc:
        message = mask(str(exc), hidden)
        advice = (FILES_DISAGREE_ADVICE,) if check == FILES_DISAGREE else ()
        try:
            path = write_refused(layout, notes, check, message)
        except RecordNotSavedError as failed:
            # The refusal is still the answer; a note that could not be written must not replace it.
            refused = InvalidInputError(
                f"{message.rstrip('.')}. The CLI could not write the refusal note: {str(failed).rstrip('.')}."
            )
        else:
            refused = InvalidInputError(
                f"{message.rstrip('.')}. The CLI added nothing to the record. The refusal note is "
                f"{layout.relative(path)}."
            )
        refused.next_steps = advice
        raise refused from None


@contextmanager
def refusing(layout: OutLayout, applied: Applied, check: str) -> Iterator[None]:
    """If a check made after the three files were read refuses them, write a note that names it, and stop."""
    with _refusing(layout, applied.notes, applied.hidden, check):
        yield


def same_tool(iac_tool: IacTool, plan: PlanReading, log: ApplyReading, state: StateReading | None) -> None:
    """Refuse readings that the tool about to hold them to each other did not make. Each reading names its tool."""
    tools = {plan.tool, log.tool} | (set() if state is None else {state.tool})
    if tools != {iac_tool.name}:
        files = (
            "The applied plan and the apply log" if state is None else "The applied plan, the apply log and the state"
        )
        raise InvalidInputError(f"{files} were not all read as {iac_tool.name} files.")


def read_apply(inputs: PostDeployInputs, layout: OutLayout, prior: Prior | None) -> Applied:
    """Read the files, and refuse them if they do not come from the same apply."""
    iac_tool = inputs.iac_tool
    digests = inputs.origin.terms.digests
    plan, log = iac_tool.read_plan(inputs.applied_plan), iac_tool.read_apply_log(inputs.apply_log)
    state, given_state = None, None
    if inputs.state is not None:
        state = iac_tool.read_state(inputs.state)
        given_state = NotedFile.of(inputs.state, digests.given_file(state.source_digest))
    same_tool(iac_tool, plan, log, state)
    facts = plan_facts(
        plan,
        iac_tool,
        inputs.policy,
        digests=digests,
        saved_plan=saved_plan_file(inputs.saved_plan),
    )
    hidden = hidden_addresses(facts, plan)
    record = None if prior is None else {"run_id": prior.car.run.id, "digest": prior.digest}
    notes = NoteFacts(
        applied_plan=NotedFile.of(inputs.applied_plan, digests.given_file(plan.source_digest)),
        apply_log=NotedFile.of(inputs.apply_log, digests.given_file(log.source_digest)),
        state=given_state,
        executor=inputs.executor.model_dump(mode="json"),
        plan_digest={"digest": facts.digest.value, "digest_version": facts.digest.version},
        timing=None if log.timing is None else log.timing.model_dump(mode="json"),
        record=record,
    )
    named = None
    if state is not None and inputs.state is not None:
        with _refusing(layout, notes, hidden, STATE_NOT_NAMED):
            named = digested(digests, state, inputs.policy, named=f"{inputs.state}")
        # From here on, a note names the state as the record does.
        notes = replace(notes, state=NotedFile.of(inputs.state, named.digest.value))
    with _refusing(layout, notes, hidden, FILES_DISAGREE):
        reading = iac_tool.read_deployment(plan, log, named)
    # The reader names the apply log by the plain digest of its bytes. The record, its contexts and every later check
    # read it in the form the run names given files by, from this one copy.
    reading = replace(reading, apply=named_by_the_run(reading.apply, digests))
    return Applied(iac_tool, plan, facts, log, named, reading, hidden, notes)


def named_by_the_run(apply: Apply, digests: DigestRule) -> Apply:
    """``apply`` with the apply log named in the form the run names given files by."""
    if apply.source.digest is None:
        return apply
    document = apply.model_dump(mode="json", by_alias=True)
    document["source"]["digest"] = digests.given_file(apply.source.digest)
    return Apply.model_validate(document)


def unbound(layout: OutLayout, applied: Applied) -> NoReturn:
    """There is no plan-stage record. Write a note saying no plan was checked before the apply, and stop."""
    message = (
        f"There is no plan-stage record for unit {layout.unit!r} under --out, so no plan was checked before this apply."
    )
    try:
        path = write_unbound(layout, applied.notes)
    except RecordNotSavedError as failed:
        # The apply is still unbound; a note that could not be written must not change that answer.
        raise SourceNotIdentifiedError(
            f"{message} The CLI could not write its note: {str(failed).rstrip('.')}."
        ) from None
    raise SourceNotIdentifiedError(f"{message} The note about this apply is {layout.relative(path)}.")


def comparable(car: CAR, applied: PlanDigest, inputs: PostDeployInputs) -> None:
    """Refuse when the applied plan cannot be compared fairly with the checked plan.

    Without this, the binding check could fail even though the same plan was
    applied. Its failure would then wrongly say that another plan was applied.
    """
    recorded = iac_change(car).plan
    if applied.tool != recorded.tool:
        raise InvalidInputError(
            f"The plan stage read a {recorded.tool} plan, but these files were read as {applied.tool} files. "
            f"Give {recorded.tool} files."
        )
    if applied.version != recorded.digest_version:
        raise InvalidInputError(
            "Different versions of iltero computed the two plan digests (rule "
            f"{recorded.digest_version!r} at the plan stage, {applied.version!r} now). Run both stages with one "
            "version."
        )
    if (recorded.artifact_digest is None) != (inputs.saved_plan is None):
        raise InvalidInputError(
            "The plan stage was not given --saved-plan, so this stage cannot compare the saved plan file. Run this "
            "stage without it. For the next change, give --saved-plan at both stages, so that hidden values are "
            "compared too."
            if recorded.artifact_digest is None
            else "The plan stage was given --saved-plan, but this stage was not. Give --saved-plan."
        )
    if inputs.environment is not None and inputs.environment != car.subject.environment_name:
        raise InvalidInputError(
            f"--environment {inputs.environment!r}: This record is for environment {car.subject.environment_name!r}."
        )


def _ran_anything(apply: Apply) -> bool:
    """Whether any operation may have run. An outcome nothing could settle counts as one that may have.

    A change that needs no operation runs none, even when its outcome is unknown.
    """
    for change in apply.changes:
        unknown = isinstance(change.completed, OutcomeUnknown) or isinstance(change.outcome, OutcomeUnknown)
        if change.required and unknown:
            return True
        if change.completed or change.outcome in ("applied", "errored"):
            return True
    return False


def apply_started(apply: Apply) -> str | None:
    """When the apply started, by the log. ``None`` only when no operation ran, so there was nothing to gate."""
    if apply.timing is not None:
        return apply.timing.started_at
    if _ran_anything(apply):
        raise InvalidInputError(
            "The apply log shows changes but no time at which the apply started, so the CLI cannot check that the "
            "plan stage ran first."
        )
    return None


def plan_before(car: CAR, started_at: str | None) -> None:
    """Refuse when the plan stage ran after the apply had started. It could not have stopped the apply."""
    observed = car.stages[Stage.PLAN].observed_at
    if started_at is not None and datetime.fromisoformat(observed) > datetime.fromisoformat(started_at):
        raise InvalidInputError(
            f"The plan stage ran at {observed}, after the apply had started at {started_at}, so it could not have "
            "stopped the apply."
        )


def diagnostics_shown(applied: Applied) -> None:
    """Refuse when an error or warning in the apply log names an address the policy hides.

    The record keeps each message's address and its one-line summary, so both are checked.
    """
    for diagnostic in applied.log.diagnostics:
        quoted = any(address in diagnostic.summary for address in applied.hidden)
        if diagnostic.address in applied.hidden or quoted:
            raise InvalidInputError("The apply log reports on a resource whose address the redaction policy hides.")


def covered_by_the_plan(applied: Applied, policy: RedactionPolicy, identity: dict[str, Any]) -> None:
    """Refuse identities the redaction policy cannot be checked against.

    The policy can hide an address only where the applied plan names the
    resource. A plan made with ``-target`` leaves the other resources out,
    but the state still lists them. If the policy hides values by configured
    paths, the CLI cannot tell whether it would hide those addresses too.
    """
    planned = {resource["address"] for resource in applied.plan.observation["resources"]}
    if policy.additional_paths and addresses_in(identity) - planned:
        raise InvalidInputError(
            "The state lists resources that the applied plan leaves out, and the redaction policy hides values by "
            "configured paths. So the CLI cannot check the addresses of those resources against the policy."
        )
