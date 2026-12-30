"""The run a check command works in, and the server that opened it when a server did.

The IaC check, the image build and the image deployment each ask the server for their run in their own module, and
each gives back a ``Session``. A ``Session`` names the run's origin. For a run the server opened, it also holds the
``ServerLink`` that reaches the server. The run token in the link stays inside this process.

What a change run's stages share is here too: the run settings a stage needs, and the checks on the record an
earlier stage wrote.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.change_types.common.scanner_requirements import check_scanner_requirements
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.scanners import ScannerRequirements
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.bundle.signing_keys import SigningKeysSource, refuse_empty_setting
from iltero.assurance.run.after_the_change import (
    ASK_BEFORE_RUNNING_AGAIN,
    STAGES_AFTER_THE_CHANGE,
    after_an_applied_change,
)
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import RunOrigin, ServedRun, ServedScannerCheckMapping, passed
from iltero.assurance.run.prior import Prior
from iltero.assurance.run.served_environment import ServedEnvironment
from iltero.assurance.server_reply import StageReply
from iltero.cloud.credentials import RunToken
from iltero.cloud.models.artifact_store import ArtifactStore
from iltero.cloud.models.run_settings import RunSettings
from iltero.cloud.models.runs import RunTermsResponse, RunTokenResponse
from iltero.cloud.signing_keys_file import download_into
from iltero.core.console import print_warning
from iltero.core.exceptions import IlteroError, IntegrityError, InvalidInputError, UsageError

# What to do about options a run the server opened does not take.
SERVED_ASSERTIONS_REASON: Final = "Remove these options from the command."
# Said when the plan stage of a run the server opens is not told to send its record. Every change type has the rule.
PLAN_NEEDS_UPLOAD: Final = "The plan stage of a run the server opens must send its record to the server. Add --upload."


@dataclass(frozen=True)
class ServerLink:
    """The server that opened the run, and the run token this process holds to reach it with."""

    api_url: str
    token: RunToken
    # Which attempt of its pipeline run the job is, as the server verified it: 1, then higher when re-run.
    # ``None`` for a CI system that has no attempts.
    attempt: int | None
    # The digest of the server's reply the stage's checks read. ``None`` at a stage that reads nothing from it.
    reply_digest: str | None
    # The run's id, and whether this stage's request opened it rather than joined it.
    run_id: str
    opened: bool
    # Where the run keeps its artifacts, as the server names it; ``None`` when the run keeps none.
    artifact_store: ArtifactStore | None


@dataclass(frozen=True)
class Session:
    """The run a check command works in, and the server that opened it. ``server`` is ``None`` for a local
    run."""

    origin: RunOrigin
    server: ServerLink | None
    # What the job's reader is told: a check that could not be made, or what a local check is. ``None`` when nothing.
    warning: str | None

    def require_server(self) -> ServerLink:
        """The server that opened the run. Raise when this CLI opened it on its own."""
        if self.server is None:
            raise UsageError("this needs a run the server opened, in a project linked to a server")
        return self.server


def served_scanner_requirements(settings: RunSettings, *, scans_read_by: Activity) -> ScannerRequirements:
    """The groups of scanners the run settings require. ``scans_read_by`` is the activity whose checks read the scans.

    An infrastructure change and an image build run those scanners themselves. An image deployment runs none, and
    reads the scans of the build it deploys. A group that names a scanner the activity cannot name breaks the
    contract, so the CLI refuses the server's answer.
    """
    try:
        check_scanner_requirements(scans_read_by, settings.scanner_requirements, "the run settings")
    except ValueError as exc:
        raise IntegrityError(f"The server's answer does not fit this run: {exc}") from None
    return tuple(frozenset(requirement.any_of) for requirement in settings.scanner_requirements)


def served_change_run(
    answer: RunTokenResponse,
    *,
    scans_read_by: Activity,
    scanner_check_mapping: ServedScannerCheckMapping | None,
) -> ServedRun:
    """What a stage of a change run needs of the server's answer: the run, its environment and policy, and the
    verified commit.

    ``scanner_check_mapping`` is the mapping the server served and the CLI verified, at a stage that reads scanner
    reports. Raise for the settings of a build run, which has no environment.
    """
    settings = answer.run_settings
    environment, production = settings.environment_key, settings.policy.is_production
    if environment is None or production is None:
        raise IntegrityError("The server answered with the settings of a build run, but this stage records a change.")
    return ServedRun(
        issued_id=answer.run_id,
        environment=ServedEnvironment(environment, production, tuple(settings.allowed_pipeline_definitions)),
        advisory=settings.policy.enforcement_mode == "advisory",
        commit=answer.ci_identity.commit,
        expected_stages=tuple(Stage(stage) for stage in settings.expected_stages),
        server_time=answer.server_time,
        scanner_requirements=served_scanner_requirements(settings, scans_read_by=scans_read_by),
        vulnerability_database_age_limit_days=None
        if settings.vulnerability_database_age_limit is None
        else settings.vulnerability_database_age_limit.days,
        served_exceptions=answer.served_exceptions,
        checks_enforced_in_advisory_mode=tuple(settings.checks_enforced_in_advisory_mode),
        scanner_check_mapping=scanner_check_mapping,
        digests=answer.digests,
    )


def check_server_record(prior: Prior, layout: OutLayout, environment: str) -> None:
    """Raise unless the record an earlier stage wrote is of a run the server opened, for ``environment`` and for the
    unit ``layout`` names.

    The CLI checks this before it spends the job's identity token, because spending it can open a run.
    """
    if prior.car.run.opened_by != "server":
        raise IntegrityError(
            f"{layout.car_file}: The record was written by a local run, not by a run the server opened."
        )
    if prior.car.unit != layout.unit:
        raise IntegrityError(f"{layout.car_file}: The record is of unit {prior.car.unit}, not {layout.unit}.")
    if prior.car.subject.environment_name != environment:
        raise IntegrityError(
            f"{layout.car_file}: The record is for environment {prior.car.subject.environment_name}, not {environment}."
        )


def check_same_run(prior: Prior | None, answer: RunTermsResponse) -> None:
    """Raise unless the record an earlier stage wrote is of the run the server gave this job."""
    if prior is not None and prior.car.run.id != answer.run_id:
        raise IntegrityError(
            f"The record under --out belongs to run {prior.car.run.id}, but the server gave this job run "
            f"{answer.run_id}. Give a new folder with --out."
        )


def refuse_served_options(refused: Mapping[str, object], *, reason: str = SERVED_ASSERTIONS_REASON) -> None:
    """Refuse the options in ``refused`` that were given: a run the server opened does not take them. ``reason`` says
    what to do about them."""
    given = passed(refused)
    if given:
        raise UsageError(f"A run the server opened does not accept {', '.join(given)}. {reason}")


def signing_keys_for_a_run(
    source: SigningKeysSource, stage: Stage, now: str, *, environ: Mapping[str, str], api_url: str
) -> SigningKeysFile:
    """The signing keys file ``stage`` of a run the server opens checks with, decided at ``now``. It is asked for
    before the job's identity token is asked for or sent.

    A given file is used when there is one, and must be readable and outside the git repository. When none is given,
    the file is downloaded from the server at ``api_url``. Its expiry stops a stage, except at the stages of
    ``STAGES_AFTER_THE_CHANGE``, which say so and go on. It must list a key that can verify.
    """
    with after_an_applied_change(stage, IlteroError):
        refuse_empty_setting(environ)
        if source.path is None and source.downloaded_from is None:
            download_into(source, api_url, environ)
        source.refuse_inside_the_repository()
        found = source.required_file()
        if found.has_expired(now):
            if stage not in STAGES_AFTER_THE_CHANGE:
                raise InvalidInputError(source.expired_words(found))
            print_warning(source.expired_words(found))
        if not any(key.can_verify for key in found.keys.values()):
            unusable = InvalidInputError(
                f"The signing keys file {source.named(found.server)} lists no key that can verify assertion bundles, "
                "so the assertions the server sends could not be checked. The CLI did not ask the server for a run."
            )
            if stage in STAGES_AFTER_THE_CHANGE:
                unusable.next_steps = (ASK_BEFORE_RUNNING_AGAIN,)
            else:
                unusable.next_steps = ("Ask the server's operator for a current signing keys file.",)
            raise unusable
    return found


def server_link(api_url: str, answer: RunTokenResponse, reply: StageReply) -> ServerLink:
    """The link to the server that answered the token request with ``answer``, for a stage that read ``reply``."""
    return ServerLink(
        api_url,
        RunToken(answer.run_token),
        answer.ci_identity.job_key().attempt,
        reply.digest,
        answer.run_id,
        answer.opened,
        answer.artifact_store,
    )
