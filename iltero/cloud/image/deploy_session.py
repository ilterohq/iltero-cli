"""Whether ``image check`` checks a deployment in a run the server opened, and if so, what the run holds it to.

In a project linked to a server, each stage of an image deployment works in an
image deploy run: a run about one application's image, deployed to one
environment. The CLI gets the job's identity token and asks the server for a
run token for its stage, naming the application and the environment. The
server finds the run of the job's pipeline run for them, or opens one. The CLI
refuses the answer unless it is for that application, environment and stage,
and for this job. It then downloads the run's bundle and trusts it only after
every check passes.

The pre-deploy stage also downloads the reply the server holds for the unit,
naming the image by its repository and digest. The reply names the build of the
image that the server accepted for the environment, or none. The CLI downloads
the vulnerability scan files that build cites. The later stages
continue the record the pre-deploy stage wrote, and the CLI checks that the
record is of this run. A failure is never a reason to fall back to a local run.

A stage the unit's record leaves out because of the environment's policy asks
the server whether the run expects it. When the server answers that it does
not, and the answer agrees with the record and this job, the stage ends
without checking anything.

Everything that needs no network is checked first.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, field

from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.change_types import IMAGE_DEPLOY
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import checked_image
from iltero_schemas.models.image.deploy import check_accepted_build as build_of_image
from iltero_schemas.profiles import reads_server_held_parts

from iltero.assurance.bundle.signing_keys import SigningKeyRefusedError, SigningKeysSource
from iltero.assurance.image.deploy.options import DeployOptions
from iltero.assurance.image.deploy.run.common import deployed_image
from iltero.assurance.image.reference import ImageReference
from iltero.assurance.run.after_the_change import after_an_applied_change
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RunOrigin, RunTerms, ServedRules, local_origin
from iltero.assurance.run.prior import LeftOutStage, Prior, read_prior_or_left_out
from iltero.assurance.server_reply import NO_REPLY, StageReply
from iltero.cloud.bundles import fetch_bundle
from iltero.cloud.credentials import RunToken
from iltero.cloud.image.cited_files import fetch_cited_scan_files
from iltero.cloud.models.reply import ReplyRequest
from iltero.cloud.reply import fetch_reply
from iltero.cloud.runs.identity_call import with_job_identity
from iltero.cloud.runs.job import check_job
from iltero.cloud.runs.not_expected import StageOutOfScope, left_out_stage_answer
from iltero.cloud.runs.token import deploy_token_request, run_token
from iltero.cloud.session import (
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
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError

__all__ = ["DeploySession", "StageOutOfScope", "check_accepted_build", "deploy_session"]


@dataclass(frozen=True)
class DeploySession(Session):
    """The run a stage of an image deployment works in, with the scan files the accepted build cites, by digest, as the
    server sent them. It holds none at a stage that does not read them, and in a local run."""

    cited_scan_files: Mapping[str, bytes] = field(repr=False)


def deploy_session(
    environ: Mapping[str, str],
    *,
    stage: Stage,
    layout: OutLayout,
    options: DeployOptions,
    link: PlatformConfig | None,
    application: str | None,
    environment: str | None,
    api_url: str | None,
    refused: Mapping[str, object],
    advisory: bool,
    signing_keys_source: SigningKeysSource,
) -> DeploySession | StageOutOfScope:
    """The run a stage of an image deployment works in. It is the server's image deploy run when the project is
    linked to one, and otherwise a local run.

    ``layout`` is where the unit's record is under ``--out``. ``options`` are the deployment's options as given. A stage
    that reads the server's reply names the image it asks them for with ``--image``. ``application`` and ``environment``
    name the image deploy run. ``refused`` holds the options a run the server opened does not take, as given.
    ``advisory`` is the ``--advisory`` option of a local run. ``signing_keys_source`` gives the keys the served bundle
    and an earlier stage's record are checked against; a local run never reads it.

    A record that leaves this stage out because of the environment's policy is held to the server's answer instead,
    and gives a ``StageOutOfScope`` when the two agree. That stage reads none of its files.
    """
    if link is None:
        if application is not None:
            raise UsageError("--application names the image deploy run the server opens. A local check has none.")
        return DeploySession(local_origin(advisory=advisory), None, None, {})
    if not is_ci(environ):
        raise UsageError(
            "This project is linked to a server, so a deployment is checked in CI, in a run the server opens. No CI "
            "job was found here. Run this command in a CI job."
        )
    refuse_served_options(refused)
    if application is None or environment is None:
        raise UsageError(
            "A project linked to a server requires --application and --environment. The server finds the image deploy "
            "run by them."
        )
    request = deploy_token_request(application=application, environment=environment, stage=stage)
    url = linked_server_url(api_url, link)
    signing_keys = signing_keys_for_a_run(
        signing_keys_source, stage, now_rfc3339_milliseconds(), environ=environ, api_url=url
    )
    # The earlier stage's record is read and held to this run's request before the job's identity token is sent:
    # sending it can open a run, and the first reply request fixes the unit's image for the whole run.
    with after_an_applied_change(stage, SigningKeyRefusedError):
        prior = _prior_record(layout, stage, environment, signing_keys_source)
    if isinstance(prior, LeftOutStage):
        # Nothing else is read or asked for: the stage checks nothing.
        with Transport(url, environ, sleep=time.sleep) as transport:
            return left_out_stage_answer(transport, environ, url, request, prior, layout)
    image = deployed_image(options) if reads_server_held_parts(IMAGE_DEPLOY.name, stage) else None
    reply_request = (
        None
        if image is None
        else ReplyRequest(
            unit=layout.unit,
            checked_content=checked_image(image.repository, image.digest),
            saved_plan_file_digest=None,
            rendered_plan=None,
            addresses_named_in_the_plan=None,
        )
    )
    with Transport(url, environ, sleep=time.sleep) as transport:
        answer, identity = with_job_identity(
            environ, url, lambda job: run_token(transport, job.token, request), sleep=time.sleep
        )
        warning = check_job(environ, answer.ci_identity, identity)
        check_same_run(prior, answer)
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
        reply = NO_REPLY if reply_request is None else fetch_reply(transport, token, answer, reply_request)
        if stage is Stage.PRE_DEPLOY:
            check_own_job(reply, answer.ci_identity)
        if image is not None:
            check_accepted_build(reply, image)
        cited = fetch_cited_scan_files(transport, token, reply.accepted_build)
    origin = RunOrigin(
        RunTerms(
            served_change_run(answer, scans_read_by=IMAGE_DEPLOY, scanner_check_mapping=None),
            advisory=False,
        ),
        ServedRules(stage, trusted.identity, trusted.tarball, trusted.owed, trusted.bundled),
        reply,
    )
    return DeploySession(origin, server_link(url, answer, reply), warning, cited)


def _prior_record(
    layout: OutLayout, stage: Stage, environment: str, signing_keys_source: SigningKeysSource
) -> Prior | LeftOutStage | None:
    """The unit's record that ``stage`` extends, held to the run being asked for; ``None`` at the pre-deploy stage,
    which starts the record. Refuse a pre-deploy stage for a unit that already has a record.

    A record that leaves ``stage`` out because of the environment's policy comes back as a ``LeftOutStage``.
    """
    if stage is Stage.PRE_DEPLOY:
        if layout.car_file.exists():
            raise InvalidInputError(f"{layout.car_file}: The unit already has a record. Give a new folder with --out.")
        return None
    read = read_prior_or_left_out(layout, stage, IMAGE_DEPLOY, signing_keys_source)
    check_server_record(read.prior if isinstance(read, LeftOutStage) else read, layout, environment)
    return read


def check_accepted_build(reply: StageReply, image: ImageReference) -> None:
    """Raise when the build the server accepted is not a build of the deployed image.

    The deployed image is the build's image index, or its one image, and an index never lists itself. The contract
    refuses such a build too, but only when the stage builds its input. This check runs first, so the stage stops
    before it downloads the build's scan files or writes anything under ``--out``.
    """
    build = reply.accepted_build
    if build is None:
        return
    try:
        build_of_image(image.digest, build)
    except ValueError:
        raise IntegrityError(
            "The server named an accepted build that is not a build of the deployed image. Its platform images include "
            "the deployed image itself, or its scans name another image."
        ) from None
