"""Whether ``iac check`` runs in a run the server opened, and if so, what the run holds it to.

In a project linked to a server, ``iac check`` works in a tracked run. The
CLI gets the job's identity token and asks the server for a run token for this
stage, naming the project's stack and the environment. The server finds the
run of the job's pipeline run for them, or opens one. The CLI refuses the
answer unless it is for that stack, environment and stage, and for this job.
The run token stays inside this process: the CLI uses it for the bundle, the
reply and the uploads, and never hands it on. The CLI then downloads the run's
bundle and trusts it only after every check passes. A plan stage that runs
scanners also downloads the run's scanner check mapping and trusts it the same
way. A pre-deploy stage also downloads the reply the server holds for it,
naming its unit and the plan the unit's record names. A failure is never a
reason to fall back to a run of its own.

Everything that needs no network is checked first.

In a project that is not linked, ``iac check`` runs a run of its own.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass

from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.iac.apply_job_details import RenderedPlan
from iltero_schemas.profiles import reads_server_held_parts

from iltero.assurance.bundle.signing_keys import SigningKeyRefusedError, SigningKeysSource
from iltero.assurance.car.change import iac_change
from iltero.assurance.iac.readings import PlanDigest
from iltero.assurance.iac.run.apply_job import (
    ApplyJobFiles,
    ApplyJobPaths,
    ServedApplyJob,
    VerifiedJob,
    check_served_apply_job,
    keyed_rendered_plan,
    read_apply_job_files,
)
from iltero.assurance.run.after_the_change import after_an_applied_change
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.local_check import check_local
from iltero.assurance.run.origin import RunOrigin, RunTerms, ServedRules, local_origin
from iltero.assurance.run.prior import LeftOutStage, Prior, read_prior_or_left_out
from iltero.assurance.scanners.run_stages import runs_pinned_scanners
from iltero.assurance.server_reply import NO_REPLY, StageReply
from iltero.cloud.bundles import fetch_bundle
from iltero.cloud.credentials import RunToken
from iltero.cloud.iac.plan_addresses import keyed_addresses_of_rendered_plan
from iltero.cloud.models.reply import ReplyRequest
from iltero.cloud.models.run_settings import PinnedScannerCheckMapping
from iltero.cloud.models.runs import RunTermsResponse, RunTokenRequest
from iltero.cloud.reply import fetch_reply
from iltero.cloud.runs.identity_call import with_job_identity
from iltero.cloud.runs.job import check_job
from iltero.cloud.runs.not_expected import StageOutOfScope, left_out_stage_answer
from iltero.cloud.runs.token import run_token, stage_of_a_run, token_request
from iltero.cloud.scanner_check_mapping import fetch_scanner_check_mapping
from iltero.cloud.session import (
    PLAN_NEEDS_UPLOAD,
    Session,
    check_same_run,
    check_server_record,
    refuse_served_options,
    served_change_run,
    server_link,
    signing_keys_for_a_run,
)
from iltero.cloud.transport import Transport, linked_server_url
from iltero.cloud.verified_source import check_own_job
from iltero.config.schema import PlatformConfig
from iltero.core.ci import is_ci
from iltero.core.exceptions import EvaluatorError, IntegrityError, UsageError

__all__ = ["IacSession", "StageOutOfScope", "run_session"]


@dataclass(frozen=True)
class IacSession(Session):
    """The run ``iac check`` works in, with the files the job that applies the change gave a pre-deploy stage, as the
    CLI read and checked them. ``apply_job`` is ``None`` at every other stage."""

    apply_job: ApplyJobFiles | None


def run_session(
    environ: Mapping[str, str],
    *,
    stage: Stage,
    layout: OutLayout,
    link: PlatformConfig | None,
    environment: str | None,
    api_url: str | None,
    refused: Mapping[str, object],
    advisory: bool,
    local: bool,
    upload: bool,
    store: bool,
    apply_job: ApplyJobPaths,
    signing_keys_source: SigningKeysSource,
) -> IacSession | StageOutOfScope:
    """The run ``iac check`` works in: the server's when the project is linked to one, otherwise its own.

    ``link`` is the project's link to a server. ``environment`` is ``--environment``, which a tracked run needs.
    ``layout`` is where the unit's record is under ``--out``. A stage that reads the server's reply names its plan.
    ``refused`` holds the options a run the server opened does not take, as given. ``advisory`` is the ``--advisory``
    option of a local run. ``local`` is ``--local``: a plan checked in a linked project on a developer's machine, or in
    a CI job a pull request started. ``upload`` is ``--upload``, and ``store`` is ``--store``. ``apply_job`` names the
    files the job that applies the change gives a pre-deploy stage: its saved plan file, the plan rendered from it and
    the re-plan. They are read, and the saved plan file is checked, before the job's identity token is sent. The
    rendered plan is compared as soon as the run token arrives, before anything else is asked for. The session returns
    them as checked, for the stage. ``signing_keys_source`` gives the keys the served bundle, the mapping and an earlier
    stage's record are checked against. A local run never reads it.

    A record that leaves this stage out because of the environment's policy is held to the server's answer instead,
    and gives a ``StageOutOfScope`` when the two agree. That stage reads none of its files.
    """
    if link is None:
        return IacSession(local_origin(advisory=advisory), None, None, None)
    if local:
        return IacSession(
            local_origin(advisory=advisory), None, check_local(environ, stage, upload=upload, store=store), None
        )
    if not is_ci(environ):
        raise UsageError(
            "This project is linked to a server, so a check runs in CI, in a run the server opens. No CI job was "
            "found here. To check a plan on this machine, add --local. A local check writes a local record. No server "
            "holds it, and it cannot be uploaded."
        )
    refuse_served_options(refused)
    if environment is None:
        raise UsageError(
            "A project linked to a server requires --environment. "
            "The server finds the run by its stack and environment."
        )
    if stage is IAC_CHANGE.stage_that_applies_served_exceptions and not upload:
        raise UsageError(PLAN_NEEDS_UPLOAD)
    request = token_request(
        stack_id=link.stack_id, environment=environment, unit=layout.unit, stage=stage_of_a_run(stage)
    )
    url = linked_server_url(api_url, link)
    signing_keys = signing_keys_for_a_run(
        signing_keys_source, stage, now_rfc3339_milliseconds(), environ=environ, api_url=url
    )
    # The earlier stage's record is read, verified and held to this run's request before the job's identity token is
    # sent: sending it can open a run. The first reply request fixes its plan for the unit for the whole run, so a
    # record of another run must never reach the server. The reply request itself is built once the token arrives,
    # because the rendered plan it reports is keyed with the run's key.
    with after_an_applied_change(stage, SigningKeyRefusedError):
        prior = _prior_record(layout, stage, environment, signing_keys_source)
    if isinstance(prior, LeftOutStage):
        return _out_of_scope(environ, url, request, prior, layout)
    files = None if prior is None or stage is not Stage.PRE_DEPLOY else read_apply_job_files(apply_job, prior.car)
    with Transport(url, environ, sleep=time.sleep) as transport:
        answer, identity = with_job_identity(
            environ,
            url,
            lambda job: run_token(transport, job.token, request),
            sleep=time.sleep,
        )
        warning = check_job(environ, answer.ci_identity, identity)
        check_same_run(prior, answer)
        # The rendered plan's digest is keyed with the run's key, which came with the token.
        # So is the list of the plan's resource addresses. Both are made before anything else is fetched, so a plan
        # the CLI cannot report stops the stage early.
        rendered, addresses = None, None
        if prior is not None and files is not None:
            rendered = keyed_rendered_plan(files, prior.car, answer.digests)
            addresses = keyed_addresses_of_rendered_plan(files, answer.digests)
        token = RunToken(answer.run_token)
        with after_an_applied_change(stage, SigningKeyRefusedError):
            trusted = fetch_bundle(
                transport,
                token,
                answer,
                signing_keys,
                url,
                signing_keys_named=signing_keys_source.named(signing_keys.server),
            )
        mapping = (
            fetch_scanner_check_mapping(transport, token, _pinned_mapping(answer), trusted.identity, signing_keys)
            if _runs_scanners(stage, answer)
            else None
        )
        reply_request = _reply_request(prior, stage, layout, files, rendered, addresses)
        reply = NO_REPLY if reply_request is None else fetch_reply(transport, token, answer, reply_request)
    if stage is Stage.PRE_DEPLOY:
        check_own_job(reply, answer.ci_identity)
    if prior is not None and files is not None:
        _check_apply_job(reply, files, rendered, prior, answer)
    served = served_change_run(answer, scans_read_by=IAC_CHANGE, scanner_check_mapping=mapping)
    origin = RunOrigin(
        RunTerms(served, advisory=False),
        ServedRules(stage, trusted.identity, trusted.tarball, trusted.owed, trusted.bundled),
        reply,
    )
    return IacSession(origin, server_link(url, answer, reply), warning, files)


def _out_of_scope(
    environ: Mapping[str, str], url: str, request: RunTokenRequest, left_out: LeftOutStage, layout: OutLayout
) -> StageOutOfScope:
    """Ask the server about a stage the unit's record leaves out, and hold its answer to the record and this job."""
    with Transport(url, environ, sleep=time.sleep) as transport:
        return left_out_stage_answer(transport, environ, url, request, left_out, layout)


def _reply_request(
    prior: Prior | None,
    stage: Stage,
    layout: OutLayout,
    files: ApplyJobFiles | None,
    rendered: RenderedPlan | None,
    addresses: list[str] | None,
) -> ReplyRequest | None:
    """What ``stage`` sends when it asks the server for its reply, or ``None`` when it reads none. It names the plan the
    unit's record checked, and at pre-deploy the saved plan file's digest, the rendered plan the job reports and the
    keyed digests of the resource addresses that plan names."""
    if prior is None or not reads_server_held_parts(iac_change(prior.car).activity, stage):
        return None
    return ReplyRequest(
        unit=layout.unit,
        checked_content=PlanDigest.of(iac_change(prior.car).plan).checked(),
        saved_plan_file_digest=None if files is None else files.saved_plan_digest,
        rendered_plan=rendered,
        addresses_named_in_the_plan=addresses,
    )


def _check_apply_job(
    reply: StageReply, files: ApplyJobFiles, rendered: RenderedPlan | None, prior: Prior, answer: RunTermsResponse
) -> None:
    """Hold the details the server gave of the job that applies the change to this run, this job and its files."""
    if rendered is None:
        raise EvaluatorError("The pre-deploy stage has no rendered plan to compare with the server's details.")
    if reply.change_digest is None:
        raise IntegrityError("The server sent the pre-deploy stage a reply that names no change.")
    job = answer.ci_identity.job_key()
    served = ServedApplyJob(
        run_id=answer.run_id,
        change_digest=reply.change_digest,
        approvals=reply.approvals,
        production=answer.run_settings.policy.is_production,
        job=VerifiedJob(job.run_id, job.attempt, job.job_id),
        rendered_plan_sent=rendered,
    )
    check_served_apply_job(reply.apply_job_details, files, prior.car, served)


def _runs_scanners(stage: Stage, answer: RunTermsResponse) -> bool:
    """Whether ``stage`` runs the scanners the run requires: a stage the CLI runs pinned scanners at, in a run that
    requires any."""
    return runs_pinned_scanners(IAC_CHANGE, stage) and bool(answer.run_settings.scanner_requirements)


def _pinned_mapping(answer: RunTermsResponse) -> PinnedScannerCheckMapping:
    """The scanner check mapping the run settings name. Raise when a run that requires scanners names none."""
    pinned = answer.run_settings.scanner_check_mapping
    if pinned is None:
        raise IntegrityError("The run requires scanners, but its run settings name no scanner check mapping.")
    return pinned


def _prior_record(
    layout: OutLayout, stage: Stage, environment: str, signing_keys_source: SigningKeysSource
) -> Prior | LeftOutStage | None:
    """The unit's record that ``stage`` extends, held to the run being asked for; ``None`` at the plan stage.

    The pre-deploy and post-verify stages need the record. The post-deploy stage reads it when it is there. A record
    that leaves ``stage`` out because of the environment's policy comes back as a ``LeftOutStage``.
    """
    if stage is Stage.PLAN or (stage is Stage.POST_DEPLOY and not layout.car_file.exists()):
        return None
    read = read_prior_or_left_out(layout, stage, IAC_CHANGE, signing_keys_source)
    check_server_record(read.prior if isinstance(read, LeftOutStage) else read, layout, environment)
    return read
