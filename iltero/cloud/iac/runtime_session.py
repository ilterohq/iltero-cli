"""The run a runtime check works in: the server's, with what it serves the check.

A runtime check reads what a stack deployed in one environment and changes nothing. In a run the server opens, it
runs only in CI, in a project linked to that server. A run token is for one unit, so the CLI asks for one token for
each unit it records.

``open_runtime_run`` asks for the first token and reads everything the run serves: the signed bundle, the signed
scanner check mapping and the applied identities document of each unit the run settings name.
``ask_for_unit_token`` asks for a further token and refuses an answer that is not of the same run. Each token stays
inside this process. Everything that needs no network is checked before the job's identity token is sent.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from time import monotonic
from typing import Final

from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.run.origin import ServedScannerCheckMapping
from iltero.cloud.bundles import TrustedBundle, fetch_bundle
from iltero.cloud.credentials import RunToken
from iltero.cloud.iac.applied_identities import fetch_applied_identities
from iltero.cloud.identity.job_identity import ID_TOKEN_VARIABLE, JobIdentity
from iltero.cloud.identity.registry import PERMISSION_ADVICE
from iltero.cloud.models.runs import RunTokenRequest, RunTokenResponse
from iltero.cloud.runs.identity_call import with_job_identity
from iltero.cloud.runs.job import check_job
from iltero.cloud.runs.token import run_token, runtime_token_request
from iltero.cloud.scanner_check_mapping import fetch_scanner_check_mapping
from iltero.cloud.session import signing_keys_for_a_run
from iltero.cloud.transport import Transport, linked_server_url
from iltero.config.schema import PlatformConfig
from iltero.core.ci import is_ci
from iltero.core.exceptions import IlteroError, IntegrityError, UsageError

# Why a token from the variable cannot do: the CLI sends an identity token once, and each unit needs its own run token.
_NEEDS_ITS_OWN_IDENTITY_TOKENS: Final = (
    f"The CLI needs a new identity token for each unit, and it sends the token in {ID_TOKEN_VARIABLE} only once. Run "
    f"the check in a CI job that may ask its CI system for its own token, and unset {ID_TOKEN_VARIABLE}. "
    f"{PERMISSION_ADVICE}"
)


class NeedsOwnIdentityTokensError(UsageError):
    """A further run token needs a new identity token, and the job has only the one it was given."""


@dataclass(frozen=True)
class UnitToken:
    """The run token of one unit, and the server's answer that gave it."""

    unit: str
    token: RunToken
    answer: RunTokenResponse = field(repr=False)
    # A warning for the user when the CLI could not check which job the server verified. ``None`` when it could.
    warning: str | None
    # When the CLI asked for the token, on the machine's monotonic clock. The token's lifetime counts from here.
    asked_at: float = field(compare=False)


@dataclass(frozen=True)
class RuntimeRun:
    """A runtime check run and what the server serves it."""

    api_url: str
    stack_id: str
    environment: str
    # The first token the command asked for. Every further answer must be of its run.
    first_unit_token: UnitToken
    bundle: TrustedBundle = field(repr=False)
    scanner_check_mapping: ServedScannerCheckMapping = field(repr=False)
    # The bytes of each applied identities document, by digest, exactly as the server sent them. They name resources.
    applied_identities: Mapping[str, bytes] = field(repr=False)
    # Every run token the command was given. The server never gives one twice.
    issued_tokens: set[RunToken] = field(repr=False)

    @property
    def units_due(self) -> frozenset[str]:
        """Every unit the run owes a record of."""
        return units_due(self.first_unit_token)


def units_due(first: UnitToken) -> frozenset[str]:
    """The units a run owes a record of: the unit of the first token, every unit the server names without an applied
    identities document, and every unit it serves a document for."""
    answer = first.answer
    documented = (entry.unit for entry in answer.run_settings.applied_identities)
    return frozenset({first.unit, *answer.units_without_applied_identities, *documented})


def open_runtime_run(
    environ: Mapping[str, str],
    *,
    link: PlatformConfig,
    environment: str,
    unit: str,
    api_url: str | None,
    signing_keys_source: SigningKeysSource,
) -> RuntimeRun:
    """Ask the server for the runtime check run of the project's stack in ``environment``, with a token for ``unit``,
    and read everything the run serves."""
    if not is_ci(environ):
        raise UsageError(
            "A runtime check of a linked project runs in CI, in a run the server opens. No CI job was found here. Run "
            "it in a CI job."
        )
    request = runtime_token_request(stack_id=link.stack_id, environment=environment, unit=unit)
    url = linked_server_url(api_url, link)
    signing_keys = signing_keys_for_a_run(
        signing_keys_source, Stage.RUNTIME, now_rfc3339_milliseconds(), environ=environ, api_url=url
    )
    with Transport(url, environ, sleep=time.sleep) as transport:
        first, fetched = _ask(environ, url, transport, request, unit, further=False)
        answer, token = first.answer, first.token
        try:
            if len(units_due(first)) > 1 and not fetched:
                raise UsageError(_NEEDS_ITS_OWN_IDENTITY_TOKENS)
            bundle = fetch_bundle(
                transport,
                token,
                answer,
                signing_keys,
                url,
                signing_keys_named=signing_keys_source.named(signing_keys.server),
            )
            pinned = answer.run_settings.scanner_check_mapping
            if pinned is None:
                raise IntegrityError("The run settings name no scanner check mapping. The CLI stops.")
            mapping = fetch_scanner_check_mapping(transport, token, pinned, bundle.identity, signing_keys)
            documents = fetch_applied_identities(transport, token, answer.run_settings.applied_identities)
        except IlteroError as exc:
            opened = f"Run {answer.run_id} is open on the server. No file and no record was sent to it."
            exc.next_steps = (*exc.next_steps, opened)
            raise
    return RuntimeRun(url, link.stack_id, environment, first, bundle, mapping, documents, {token})


def ask_for_unit_token(environ: Mapping[str, str], run: RuntimeRun, unit: str) -> UnitToken:
    """A further token of ``run``, for ``unit``. Raise unless the answer is of the same run, says the same of it and
    holds a token the command was not given before."""
    request = runtime_token_request(stack_id=run.stack_id, environment=run.environment, unit=unit)
    with Transport(run.api_url, environ, sleep=time.sleep) as transport:
        found, _ = _ask(environ, run.api_url, transport, request, unit, further=True)
    first, answer = run.first_unit_token.answer, found.answer
    if answer.run_id != first.run_id:
        raise IntegrityError(f"The server answered for run {answer.run_id}, not for run {first.run_id}. The CLI stops.")
    if answer.run_settings != first.run_settings or not answer.digests.has_same_key_as(first.digests):
        raise IntegrityError(
            f"The server's answer for unit {unit} has other run settings or another digest key than its first answer. "
            "The CLI stops."
        )
    if (answer.units_without_applied_identities, answer.current_units_known_from) != (
        first.units_without_applied_identities,
        first.current_units_known_from,
    ):
        raise IntegrityError(
            f"The server's answer for unit {unit} says other things about the run's units than its first answer. The "
            "CLI stops."
        )
    if found.token in run.issued_tokens:
        raise IntegrityError(f"The server gave unit {unit} a run token it had already given. The CLI stops.")
    run.issued_tokens.add(found.token)
    return found


def _ask(
    environ: Mapping[str, str],
    url: str,
    transport: Transport,
    request: RunTokenRequest,
    unit: str,
    *,
    further: bool,
) -> tuple[UnitToken, bool]:
    """Send ``request`` with the job's identity token, and hold the answer to this job. Also return whether the CLI
    fetched the identity token itself, so it can fetch another."""

    def send(job: JobIdentity) -> RunTokenResponse:
        if further and not job.fetched:
            raise NeedsOwnIdentityTokensError(_NEEDS_ITS_OWN_IDENTITY_TOKENS)
        return run_token(transport, job.token, request)

    asked_at = monotonic()
    answer, identity = with_job_identity(environ, url, send, sleep=time.sleep)
    warning = check_job(environ, answer.ci_identity, identity)
    return UnitToken(unit, RunToken(answer.run_token), answer, warning, asked_at), identity.fetched
