"""What every CI system that can issue an identity token gives the CLI, in terms that name no CI system.

A CI system can give a job an identity token: a short-lived JSON Web Token
(JWT) it signs, which names the job. The CLI never sends an identity token twice. It
asks the CI system for one just before it uses it, so the token is never
handed between steps.

Each CI system is one module that implements ``IdTokenSource``, keyed by the
same ``name`` as its ``CiProvider``. Asking for a token is a network call
that handles a credential, so these modules live under ``cloud/``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Protocol, runtime_checkable

from iltero.cloud.credentials import IdentityToken


@runtime_checkable
class IdTokenSource(Protocol):
    """A CI system that issues identity tokens to its jobs."""

    @property
    def name(self) -> str:
        """The CI system's name, the same as its ``CiProvider``'s."""
        ...

    @property
    def permission_advice(self) -> str:
        """A sentence that says how a job on this CI system gets the permission to ask for an identity token."""
        ...

    def available(self, environ: Mapping[str, str]) -> bool:
        """Whether this job may ask for an identity token. A job without the permission to ask may not."""
        ...

    def request(self, environ: Mapping[str, str], audience: str, *, sleep: Callable[[float], None]) -> IdentityToken:
        """A new identity token for this job, minted for ``audience``."""
        ...

    def job_id(self, token: IdentityToken) -> str | None:
        """The job's own number, as the token names it; ``None`` when the token names no job."""
        ...
