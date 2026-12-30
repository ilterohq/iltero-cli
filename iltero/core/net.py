"""URL rules shared by everything that talks to the network."""

from __future__ import annotations

from urllib.parse import urlparse

from iltero.core.exceptions import UsageError


def enforce_https_only(url: str) -> None:
    """Refuse any URL that is not ``https`` with a host and no embedded credentials.

    There is no exception for localhost: the URLs this guards — the server's
    API and presigned storage links whose query string carries a credential
    — never legitimately point at a developer workstation over plain HTTP.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise UsageError("The URL must use HTTPS, name a host and carry no credentials.")


def redact_presigned_url(url: str) -> str:
    """Return ``url`` reduced to scheme, host and path; the query holds a presigned credential."""
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if parsed.port:
        host = f"{host}:{parsed.port}"
    return f"{parsed.scheme}://{host}{parsed.path}" + ("?[REDACTED]" if parsed.query else "")
