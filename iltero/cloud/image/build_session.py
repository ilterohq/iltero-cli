"""Whether ``image check`` runs in a build run the server opened, and if so, what the run holds it to.

In a project linked to a server, ``image check`` works in a build run: a run
about one application, the software whose image the build pushed. The CLI gets
the job's identity token and asks the server for a run token for the plan
stage, naming the application. The server finds the build run of the job's
pipeline run for it, or opens one. The CLI refuses the answer unless it is for
that application and stage, and for this job. It then downloads the run's
bundle and trusts it only after every check passes. It also downloads the
reply the server holds for the build, naming the unit and the image. The reply
holds the commit the server verified for the job that opened the run, and that
commit must be this job's. A failure is never a reason to fall back to a run of
its own.

Everything that needs no network is checked first.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from functools import partial
from typing import Final

from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.change_types import IMAGE_BUILD
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import checked_image
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.image.build.tracked_scans import FetchDatabase
from iltero.assurance.image.reference import ImageReference
from iltero.assurance.run.local_check import check_local
from iltero.assurance.run.origin import RunOrigin, RunTerms, ServedRules, ServedRun, local_origin
from iltero.assurance.run.served_scans import ServedImageScans
from iltero.assurance.server_reply import StageReply
from iltero.cloud.bundles import fetch_bundle
from iltero.cloud.credentials import RunToken
from iltero.cloud.image.database_archive import database_inputs
from iltero.cloud.image.served_scans import served_image_scans
from iltero.cloud.models.reply import ReplyRequest
from iltero.cloud.models.runs import RunTermsResponse, RunTokenResponse
from iltero.cloud.reply import fetch_reply
from iltero.cloud.runs.identity_call import with_job_identity
from iltero.cloud.runs.job import check_job
from iltero.cloud.runs.token import build_token_request, run_token
from iltero.cloud.session import (
    PLAN_NEEDS_UPLOAD,
    Session,
    refuse_served_options,
    served_scanner_requirements,
    server_link,
    signing_keys_for_a_run,
)
from iltero.cloud.transport import Transport, linked_server_url
from iltero.cloud.verified_source import names_same_commit_and_run
from iltero.config.schema import PlatformConfig
from iltero.core.ci import is_ci
from iltero.core.exceptions import IntegrityError, UsageError

# A build is checked at its plan stage, the only stage a build run has.
STAGE = Stage.PLAN
# Why a run the server opened takes no scan file.
SERVED_SCANS_REASON: Final = (
    "A run the server opened reads no scan the pipeline gives. To check scans on your own machine, add --local."
)


def refuse_scan_options_of_a_served_run(
    refused: Mapping[str, object], *, link: PlatformConfig | None, local: bool
) -> None:
    """Refuse the options that give files of the pipeline's own scans, as given in ``refused``, when the check would
    run in a build run the server opens: the project is linked and ``--local`` is not given. No file is read first."""
    if link is not None and not local:
        refuse_served_options(refused, reason=SERVED_SCANS_REASON)


def build_session(
    environ: Mapping[str, str],
    *,
    unit: str,
    image: ImageReference,
    link: PlatformConfig | None,
    application: str | None,
    api_url: str | None,
    refused: Mapping[str, object],
    advisory: bool,
    local: bool,
    upload: bool,
    store: bool,
    signing_keys_source: SigningKeysSource,
) -> Session:
    """The run ``image check`` works in. It is the server's build run when the project is linked to one, and
    otherwise a local run.

    ``application`` names the application the build is of, which a build run needs. ``image`` is the image the unit's
    build pushed. ``refused`` holds the options a run the server opened does not take, as given. ``advisory`` is the
    ``--advisory`` option of a local run. ``local`` is ``--local``, ``upload`` is ``--upload`` and ``store`` is
    ``--store``. ``signing_keys_source`` gives the keys the served bundle is checked against; a local run never reads
    it.
    """
    if (link is None or local) and application is not None:
        raise UsageError("--application names the build run the server opens. A local check has none.")
    if link is None:
        return Session(local_origin(advisory=advisory), None, None)
    if local:
        return Session(local_origin(advisory=advisory), None, check_local(environ, STAGE, upload=upload, store=store))
    if not is_ci(environ):
        raise UsageError(
            "This project is linked to a server, so a build is checked in CI, in a run the server opens. No CI job was "
            "found here. To check the image on this machine, add --local. A local check writes a local record. No "
            "server holds it, and it cannot be uploaded."
        )
    refuse_served_options(refused)
    if application is None:
        raise UsageError(
            "A project linked to a server requires --application. The server finds the build run by its application."
        )
    if not upload:
        raise UsageError(PLAN_NEEDS_UPLOAD)
    request = build_token_request(application=application)
    reply_request = ReplyRequest(
        unit=unit,
        checked_content=checked_image(image.repository, image.digest),
        saved_plan_file_digest=None,
        rendered_plan=None,
        addresses_named_in_the_plan=None,
    )
    url = linked_server_url(api_url, link)
    signing_keys = signing_keys_for_a_run(
        signing_keys_source, STAGE, now_rfc3339_milliseconds(), environ=environ, api_url=url
    )
    with Transport(url, environ, sleep=time.sleep) as transport:
        answer, identity = with_job_identity(
            environ, url, lambda job: run_token(transport, job.token, request), sleep=time.sleep
        )
        warning = check_job(environ, answer.ci_identity, identity)
        image_scans = served_image_scans(answer)
        token = RunToken(answer.run_token)
        trusted = fetch_bundle(
            transport,
            token,
            answer,
            signing_keys,
            url,
            signing_keys_named=signing_keys_source.named(signing_keys.server),
        )
        reply = fetch_reply(transport, token, answer, reply_request)
    check_verified_source(reply, answer)
    origin = RunOrigin(
        RunTerms(served_build(answer, image_scans), advisory=False),
        ServedRules(STAGE, trusted.identity, trusted.tarball, trusted.owed, trusted.bundled),
        reply,
    )
    return Session(origin, server_link(url, answer, reply), warning)


def database_download(environ: Mapping[str, str]) -> FetchDatabase:
    """How a stage gets the vulnerability databases of the scanners it runs, with the connection settings of
    ``environ``. Nothing is downloaded until the stage asks."""
    return partial(database_inputs, environ)


def check_verified_source(reply: StageReply, answer: RunTermsResponse) -> None:
    """Raise unless the commit, repository and CI run the server verified for the run are this job's, as the server
    named them. Raise when the reply lacks the commit or the outcome of the attestation check, which a build run's
    reply always holds.

    The job that opened the run may be another job of the same pipeline run, or an earlier attempt of it, so the
    job and the attempt are not compared.
    """
    verified = reply.verified_source
    if isinstance(verified, NotSuppliedByTheServer) or isinstance(reply.attestation_outcome, NotSuppliedByTheServer):
        raise IntegrityError("The server sent the reply of a build run without the commit it verified or its check.")
    if not names_same_commit_and_run(verified, answer.ci_identity):
        raise IntegrityError("The server verified a different commit or CI run for this build run from this job's.")


def served_build(answer: RunTokenResponse, image_scans: ServedImageScans | None) -> ServedRun:
    """What the build stage needs of the server's answer: the run, its enforcement mode and the verified commit, and
    ``image_scans``, what the server fixed for its scans.

    Raise for the settings of a change run: ``image check`` records a build.
    """
    settings = answer.run_settings
    if settings.application_key is None:
        raise IntegrityError("The server answered with the settings of a change run, but image check records a build.")
    return ServedRun(
        issued_id=answer.run_id,
        environment=None,
        advisory=settings.policy.enforcement_mode == "advisory",
        commit=answer.ci_identity.commit,
        expected_stages=tuple(Stage(stage) for stage in settings.expected_stages),
        server_time=answer.server_time,
        scanner_requirements=served_scanner_requirements(settings, scans_read_by=IMAGE_BUILD),
        vulnerability_database_age_limit_days=None,
        # A build run applies no served exceptions, and no scanner check mapping.
        served_exceptions=None,
        checks_enforced_in_advisory_mode=tuple(settings.checks_enforced_in_advisory_mode),
        scanner_check_mapping=None,
        digests=answer.digests,
        image_scans=image_scans,
    )
