"""The pre-deploy stage of an image deployment: the approval gate before the image is deployed. It starts the record.

The change is the image, by its repository and digest, deployed in the
unit's environment. Its change digest names exactly that, so an approval of
the digest approves exactly that image there. The stage evaluates the change
against the parts only the server holds: approvals, earlier
evaluations and whether the commit the image was built from was reviewed. In
a run the server opened, the reply also names the build of the image that the
server accepted for the environment, or none. The record and
every check's input name that build. In a local run, no
server holds any reply, so each part reads as unknown, a check that reads one is
not decided, and the record names no build.

In a run the server opened, the stage takes its reference time from when the
server issued its reply. It keeps a copy of the exceptions the server served it,
and the record states what the environment's policy holds the accepted build's
scans to. It reads the scan files the accepted build cites, and its checks read
what they found. The record keeps an exact copy of each file.

The run's id comes from the image, the environment, the commit and the
assertions, so nothing is random.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.canonical import digest_of, local_run_id, now_rfc3339_milliseconds
from iltero_schemas.canonical.common.change import change_digest
from iltero_schemas.change_types import ImageDeploy
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import checked_image
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.image.deploy import AcceptedBuild, VulnerabilityScanSettings, accepted_scans
from iltero_schemas.models.image.vulnerability_exception_coverage import related_ids_of
from iltero_schemas.models.image.vulnerability_findings_input import accepted_image_findings, part_dump

from iltero.assurance.car.build import start_record
from iltero.assurance.car.coverage import required_assertion_digest
from iltero.assurance.context.builder import EvaluationRun
from iltero.assurance.context.server_reply import redacted_reply
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.image.deploy.cited_scans import CitedScans, read_cited_scans
from iltero.assurance.image.deploy.context import DeployEnvelope, image_change
from iltero.assurance.image.deploy.options import DeployOptions
from iltero.assurance.image.deploy.run.common import (
    ACTIVITY,
    DeployInputs,
    Evaluated,
    common_parts,
    deploy_inputs,
    deploy_scope,
    deployed_image,
    evaluate_stage,
    layout_of,
    stage_rules,
    write_stage,
)
from iltero.assurance.image.deploy.run.served_exceptions import applied_findings_exceptions, failed_assertions
from iltero.assurance.image.reference import ImageReference
from iltero.assurance.image.vulnerability_scans.scan_stage import keep_scan_files
from iltero.assurance.run.attribution import placement_of, project_tree_of, scope_of, source_of
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RunOrigin, ServedRun
from iltero.assurance.run.record import fix_image_change, open_run
from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome, StageFiles, runner_time
from iltero.assurance.server_reply import NOT_SUPPLIED, kept_part
from iltero.core.exceptions import IntegrityError, InvalidInputError
from iltero.core.fs import ensure_output_dir, exclusive

STAGE: Final = Stage.PRE_DEPLOY


def _run_key(image_digest: str, environment: str, commit: str, compiled: CompiledSet) -> str:
    """What a local run takes its id from: the image, its environment, the commit and the assertions."""
    return digest_of(
        {
            "image": image_digest,
            "environment": environment,
            "commit": commit,
            "assertions": required_assertion_digest(compiled),
        }
    )


def _reference_time(origin: RunOrigin, observed_at: str) -> ReferenceTime:
    """The time every check of the stage is judged at. A run the server opened takes it from when the server issued
    its reply, so whether a served exception is in force is decided on the server's clock. A local run uses the time
    it observed."""
    if origin.terms.served is None:
        return runner_time(observed_at)
    if origin.reply.issued_at is None:
        raise IntegrityError("The server opened the run but sent the pre-deploy stage no reply.")
    return ReferenceTime(value=origin.reply.issued_at, source="server")


def _scan_settings(served: ServedRun | None, accepted: AcceptedBuild | None) -> VulnerabilityScanSettings | None:
    """What the environment's policy holds the accepted build's vulnerability scans to: the groups of scanners each
    platform image's scans must meet, and how many days old a database may be. ``None`` in a local run, and when the
    server accepted no build."""
    if served is None or accepted is None:
        return None
    days = served.vulnerability_database_age_limit_days
    if days is None:
        raise IntegrityError("The server opened an image deploy run but set no vulnerability database age limit.")
    groups = sorted(sorted(group) for group in served.scanner_requirements)
    return VulnerabilityScanSettings.model_validate(
        {"scanner_requirements": [{"any_of": group} for group in groups], "vulnerability_database_age_limit_days": days}
    )


def _record(inputs: DeployInputs, layout: OutLayout, image: ImageReference, cited: CitedScans) -> AssureOutcome:
    """Evaluate the change and start the unit's record, with the run's and the unit's files locked. ``cited`` holds the
    scans the accepted build cites."""
    origin = inputs.origin
    terms = origin.terms
    placement = placement_of(inputs.repo)
    source = source_of(placement, scratch=inputs.scratch)
    terms.check_source(source)
    project_tree = project_tree_of(placement, source.commit.sha, scratch=inputs.scratch)
    environment = terms.environment(inputs.environment, source, inputs.config)
    checked = checked_image(image.repository, image.digest)
    digest = change_digest(ACTIVITY.change_type, inputs.unit, environment, checked.model_dump(mode="json"))
    origin.reply.check_change(digest)
    rules = stage_rules(inputs, STAGE)
    observed_at = now_rfc3339_milliseconds()
    reference_time = _reference_time(origin, observed_at)
    origin.reply.check_decided_by(reference_time)
    run_record = fix_image_change(
        open_run(
            layout,
            run_identity=terms.run_identity(
                local_run_id(_run_key(image.digest, environment, source.commit.sha, rules.compiled))
            ),
            content_digest=image.digest,
            environment=environment,
            started_at=observed_at,
            stages=deploy_scope(inputs),
            units_file=inputs.units_file,
        ),
        layout,
        image_digest=image.digest,
        change_digest=digest,
    )
    run_id = run_record["run"]["id"]
    origin.reply.check_approvals(digest, run_id)
    given_parts, redaction = redacted_reply(origin.reply, inputs.policy, apply_job=False)
    # The build the server accepted for the environment, copied from the reply this stage read. A run this CLI opens on
    # its own has no reply: its record names no build, and its inputs mark the build as unknown.
    accepted = origin.reply.accepted_build
    build = None if accepted is None else accepted.model_dump(mode="json")
    # The build is unknown exactly when the production flag is: both come from the server's answer.
    opened_by_server = terms.production is not None
    change = image_change(
        digest,
        image.repository,
        image.digest,
        accepted,
        opened_by_server=opened_by_server,
    )
    # Every input and the record name the environment, and whether it is production, from this one scope.
    scope = scope_of(environment, terms.served_environment)
    # What the scans of the accepted build found, judged at this deployment's time and by its environment's policy. A
    # platform image the build cites no scan of reads as not scanned.
    settings = _scan_settings(terms.served, accepted)
    findings = accepted_image_findings(
        image.digest,
        accepted if opened_by_server else NOT_SUPPLIED,
        cited.tool_scans,
        reference_time=reference_time.value,
        age_limit_days=None if settings is None else settings.vulnerability_database_age_limit_days,
        scanner_requirements=[] if settings is None else settings.scanner_requirements,
    )
    envelope = DeployEnvelope(
        EvaluationRun(run_id, ACTIVITY.name, observed_at),
        inputs.unit,
        common_parts(scope, reference_time, source, change),
        # The run the input belongs to, which an approval of a run names, and what the scans of the accepted build
        # found.
        {"run": {"id": run_id}, **given_parts, "vulnerability_findings": part_dump(findings)},
    )
    run, ran = evaluate_stage(
        inputs,
        rules,
        envelope,
        stage=STAGE,
        source_commit=source.commit.sha,
        checked_content=checked,
        served_by=origin.reply.served_by,
    )
    body = ImageDeploy.model_validate(
        {
            "activity": ACTIVITY.name,
            "digest": digest,
            "image": {"repository": image.repository, "digest": image.digest, "tag_resolution": None},
            "build": build,
            "accepted_external_image": None,
            "vulnerability_scan_settings": None if settings is None else settings.model_dump(mode="json"),
            "deployment": None,
            "drift_check": None,
        }
    )
    document = start_record(
        run=run_record,
        unit=inputs.unit,
        subject={
            "kind": "change",
            # The record names whether its environment is production exactly as every input of the run does.
            "environment": None
            if scope.environment is None
            else scope.environment.model_dump(mode="json", by_alias=True),
            "unit": inputs.unit,
            "project_directory": placement.project_directory,
            "project_tree": project_tree,
            "source": source.model_dump(mode="json"),
        },
        change=body.model_dump(mode="json", by_alias=True),
        redaction_policy=inputs.policy,
    )
    stage_files = StageFiles(layout, STAGE, observed_at)
    ensure_output_dir(layout.stage_dir(STAGE))
    # The images an exception must cover to except the accepted build's findings. None when no build was accepted.
    scans = accepted_scans(accepted)
    applied = applied_findings_exceptions(
        stage_files,
        terms.served,
        failed_assertions(run.events),
        findings=findings,
        related_ids=related_ids_of(cited.tool_scans),
        images=None if scans is None else scans.images_an_exception_covers,
        at=reference_time.value,
    )
    evaluated = Evaluated(
        stage_files=stage_files,
        reference_time=reference_time,
        compiled=rules.compiled,
        run=run,
        ran=ran,
        redaction=redaction,
        source_digest=digest,
        # The approvals and the commit review every input carried, or the marker that says why the stage kept none.
        approvals=kept_part(given_parts, "approvals", run.events),
        commit_review=kept_part(given_parts, "commit_review", run.events),
        served_exceptions=applied,
    )
    return write_stage(
        inputs,
        evaluated,
        document=document,
        run_record=run_record,
        evidence=[
            stage_files.redaction_policy(inputs.policy),
            *keep_scan_files(stage_files, cited.kept_files, inputs.policy),
        ],
        required_assertion_digest=None,
    )


def assure_image_pre_deploy(request: AssureRequest, options: DeployOptions) -> AssureOutcome:
    """Run the pre-deploy stage of one image deployment and start the unit's record."""
    inputs = deploy_inputs(request, options, STAGE, options.unused_at(STAGE))
    image = deployed_image(options)
    layout = layout_of(inputs)
    # The cited files are read first, so a file the stage refuses leaves nothing under --out.
    cited = read_cited_scans(inputs.origin.reply.accepted_build, options.cited_scan_files, inputs.policy)
    ensure_output_dir(layout.unit_dir)
    with exclusive(layout.run_file), exclusive(layout.car_file):
        if layout.car_file.exists():
            raise InvalidInputError(f"{layout.car_file}: The unit already has a record. Give a new folder with --out.")
        return _record(inputs, layout, image, cited)
