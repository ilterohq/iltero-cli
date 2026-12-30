"""The job's identity token, for the server's audience: asked of the CI system, or read from ``ILTERO_ID_TOKEN``.

The CLI asks the CI system that runs the job for a new token, minted for the
server, just before it sends it. The token is never written to a file, a job
output or the environment, and never handed to another step. Only a job on a
CI system the CLI cannot ask, or a person running the CLI by hand, sets
``ILTERO_ID_TOKEN`` instead. A job that can ask its CI system and also sets
``ILTERO_ID_TOKEN`` is refused, so a token from elsewhere is never used in
its place.

The CLI reads the job's own number only from a token it fetched itself. A
token from ``ILTERO_ID_TOKEN`` may come from anywhere, so it names no job
the CLI can vouch for.

The audience is the server's API origin followed by ``/runs``, built exactly
as the server builds it from the same address.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlparse

from iltero.cloud.credentials import IdentityToken
from iltero.cloud.identity.registry import ID_TOKEN_SOURCES
from iltero.core.ci import detect_provider
from iltero.core.exceptions import UsageError

# The variable that holds a job's identity token when the CLI cannot ask the CI system for one.
ID_TOKEN_VARIABLE: Final = "ILTERO_ID_TOKEN"  # noqa: S105 - the name of a variable, not a token
# The path the server's audience adds to the API's origin.
_AUDIENCE_PATH: Final = "/runs"


@dataclass(frozen=True)
class JobIdentity:
    """The job's identity token, whether the CLI fetched it from the CI system, and the job the token names.

    ``job_id`` is ``None`` when the token names no job, or came from ``ILTERO_ID_TOKEN``.
    """

    token: IdentityToken
    fetched: bool
    job_id: str | None


def runs_audience(api_url: str) -> str:
    """The audience the server expects: the API's scheme, host and port, followed by ``/runs``."""
    address = urlparse(api_url)
    try:
        port = f":{address.port}" if address.port else ""
    except ValueError as exc:
        raise UsageError("ILTERO_API_URL names a port that is not a number from 0 to 65535.") from exc
    return f"{address.scheme}://{address.hostname}{port}{_AUDIENCE_PATH}"


def job_identity(environ: Mapping[str, str], api_url: str, *, sleep: Callable[[float], None]) -> JobIdentity:
    """The job's identity token for the server at ``api_url``. Raise when the job has no single way to get one."""
    provider = detect_provider(environ)
    source = None if provider is None else ID_TOKEN_SOURCES.get(provider.name)
    given = environ.get(ID_TOKEN_VARIABLE)
    if source is not None and source.available(environ):
        if given:
            raise UsageError(
                f"{ID_TOKEN_VARIABLE} is set, but this job can ask its CI system for its own identity token. "
                f"Unset {ID_TOKEN_VARIABLE}."
            )
        token = source.request(environ, runs_audience(api_url), sleep=sleep)
        return JobIdentity(token, fetched=True, job_id=source.job_id(token))
    if given:
        return JobIdentity(IdentityToken.from_text(given), fetched=False, job_id=None)
    raise UsageError(
        "The CLI has no CI identity token. Run it in a CI job that may ask for one, or set "
        f"{ID_TOKEN_VARIABLE}. On GitHub Actions, give the job the `id-token: write` permission."
    )
