"""GitHub Actions: asking the runner for the job's identity token.

A job that has the ``id-token: write`` permission finds, in its environment,
the address of the runner's token service and a credential to call it with.
The CLI asks that service for a token minted for the server's audience. The
answer is ``{"value": "<token>"}``. The token names the job in its
``check_run_id`` claim.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, Final
from urllib.parse import urlencode, urlparse

from pydantic import BaseModel, ConfigDict

from iltero.cloud.credentials import CiTokenRequest, IdentityToken
from iltero.cloud.identity.claims import job_number, token_claims
from iltero.cloud.route import Route
from iltero.cloud.transport import Transport
from iltero.core.exceptions import UsageError
from iltero.core.net import enforce_https_only

# The two variables the runner sets for a job that may ask for an identity token.
_REQUEST_URL: Final = "ACTIONS_ID_TOKEN_REQUEST_URL"
_REQUEST_TOKEN: Final = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"  # noqa: S105 - the name of a variable, not a token
# The claim that names the job.
_JOB_CLAIM: Final = "check_run_id"
# The largest answer the CLI reads from the token service: one token, which is a few kilobytes.
_ANSWER_CAP: Final = 64 * 1024
# How a message names the one who answers the request.
_PEER: Final = "the runner's token service"
# Characters a token service's path or query may not hold: they would let the request leave the service's host.
_UNSAFE_PATH: Final = ("//", ":", "\\")
_UNSAFE_QUERY: Final = ("{", "}", "#")


class _TokenAnswer(BaseModel):
    """The token service's answer. GitHub documents only ``value``, and may add keys of its own, which are ignored."""

    model_config = ConfigDict(extra="ignore", strict=True)

    value: str


class GithubActionsIdTokens:
    """The identity tokens of a GitHub Actions job."""

    name: str = "github_actions"
    permission_advice: str = "On GitHub Actions, give the job the `id-token: write` permission."

    def available(self, environ: Mapping[str, str]) -> bool:
        """Whether the job has the ``id-token: write`` permission: the runner then sets both variables."""
        return bool(environ.get(_REQUEST_URL)) and bool(environ.get(_REQUEST_TOKEN))

    def request(self, environ: Mapping[str, str], audience: str, *, sleep: Callable[[float], None]) -> IdentityToken:
        """Ask the runner's token service for a token minted for ``audience``.

        The service's address must use HTTPS, and its path and query may not point anywhere else. The runner's
        credential then goes only to that host.
        """
        url = environ[_REQUEST_URL]
        enforce_https_only(url)
        address = urlparse(url)
        if not address.path.startswith("/") or any(part in address.path for part in _UNSAFE_PATH):
            raise UsageError(f"{_REQUEST_URL} does not name a token service path the CLI accepts.")
        if any(part in address.query for part in _UNSAFE_QUERY) or address.fragment:
            raise UsageError(f"{_REQUEST_URL} does not name a token service query the CLI accepts.")
        query = f"{address.query}&" if address.query else ""
        route: Route[Any, _TokenAnswer, CiTokenRequest, Any] = Route(
            name="ci_identity_token",
            purpose="asking the CI system for the job's identity token",
            peer=_PEER,
            method="GET",
            path=f"{address.path.lstrip('/')}?{query}{urlencode({'audience': audience})}",
            credential=CiTokenRequest,
            query=None,
            request=None,
            answer=_TokenAnswer,
            success=200,
            statuses=frozenset({200}),
            answer_cap=_ANSWER_CAP,
            idempotent=False,
            body_is_file=False,
            other_answers={},
            request_cap=None,
        )
        credential = CiTokenRequest(environ[_REQUEST_TOKEN])
        with Transport(f"https://{address.netloc}", environ, sleep=sleep) as transport:
            answer = transport.call(route, credential)
        return IdentityToken(answer.value)

    def job_id(self, token: IdentityToken) -> str | None:
        """The job's number, as the token's ``check_run_id`` claim gives it."""
        return job_number(token_claims(token), _JOB_CLAIM)


GITHUB_ACTIONS: Final = GithubActionsIdTokens()
