"""Settings shared by every connection the CLI opens. They set the time limits, the proxy and the trusted certificates.

The CLI reads proxy and certificate settings only from the variables named below, never from other places a library
might look. Certificate checks cannot be turned off.
"""

from __future__ import annotations

import os
import ssl
import stat
import sys
from collections.abc import Mapping
from typing import Final
from urllib.parse import urlsplit

import certifi

from iltero.core.exceptions import UsageError
from iltero.core.fs import is_link, writable_by_another_user
from iltero.core.logging import get_sensitive_filter

# How long the CLI waits to connect, to send, to read the next part of an answer, and for a free connection.
CONNECT_TIMEOUT_SECONDS: Final = 10.0
SEND_TIMEOUT_SECONDS: Final = 30.0
READ_TIMEOUT_SECONDS: Final = 60.0
# The longest wait for an answer from the server, or from the CI system's token service. A large record takes longer
# than a small one.
SERVER_ANSWER_TIMEOUT_SECONDS: Final = 100.0
POOL_TIMEOUT_SECONDS: Final = 10.0
# The proxy for HTTPS requests, and the hosts reached without it. Lowercase names are honoured too.
PROXY_VARIABLES: Final = ("HTTPS_PROXY", "https_proxy")
NO_PROXY_VARIABLES: Final = ("NO_PROXY", "no_proxy")
# The proxy for plain HTTP requests. The CLI makes none. A scanner that downloads its own database is told of it.
HTTP_PROXY_VARIABLES: Final = ("HTTP_PROXY", "http_proxy")
# A file of trusted certificate authorities that replaces the default ones (for a network that inspects TLS).
CA_BUNDLE_VARIABLES: Final = ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE")
# A folder of trusted certificate authorities, in the form OpenSSL reads, that replaces the default ones too.
CA_FOLDER_VARIABLE: Final = "SSL_CERT_DIR"
_PROXY_SCHEMES: Final = frozenset({"http", "https"})


def tls_context(environ: Mapping[str, str]) -> ssl.SSLContext:
    """Return the TLS (Transport Layer Security) settings. They require version 1.2 or later. They trust the default
    certificate authorities, or instead the file and the folder of authorities the variables name."""
    variable, bundle, folder = _authorities(environ)
    if bundle is not None or folder is not None:
        try:
            context = ssl.create_default_context(cafile=bundle, capath=folder)
        except (OSError, ssl.SSLError) as exc:
            raise UsageError(f"The CLI cannot read the certificate authorities that {variable} names.") from exc
    else:
        context = ssl.create_default_context(cafile=certifi.where())
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # The TLS session secrets are never written to a file, whatever the environment says.
    context.keylog_filename = None  # type: ignore[assignment]
    return context


def _authorities(environ: Mapping[str, str]) -> tuple[str, str | None, str | None]:
    """The file and the folder of certificate authorities the variables name, each ``None`` when none is named, and
    the variable a message names first."""
    named = {name: environ[name] for name in CA_BUNDLE_VARIABLES if environ.get(name)}
    if len(set(named.values())) > 1:
        raise UsageError(f"{' and '.join(CA_BUNDLE_VARIABLES)} name different files.")
    folder = environ.get(CA_FOLDER_VARIABLE) or None
    if folder is not None:
        _check_authority_folder(folder)
    variable, bundle = next(iter(named.items()), (CA_FOLDER_VARIABLE, None))
    return variable, bundle, folder


def scanner_network_settings(environ: Mapping[str, str]) -> dict[str, str]:
    """The proxy and certificate settings of the job for a scanner that downloads its own database, by the names the
    contract's scanner runs give them. A setting the job does not set is left out.

    The CLI holds them to the rules of its own connections, but does not read the certificate file. The scanner decides
    how it uses them. A path is made absolute, because the scanner starts in another folder. A proxy address can hold a
    password, so it is registered as a secret.
    """
    _, bundle, folder = _authorities(environ)
    settings = {
        "https_proxy": _proxy(PROXY_VARIABLES, environ),
        "http_proxy": _proxy(HTTP_PROXY_VARIABLES, environ),
        "no_proxy": next((environ[name] for name in NO_PROXY_VARIABLES if environ.get(name)), None),
        "certificate_file": None if bundle is None else os.path.abspath(bundle),
        "certificate_folder": None if folder is None else os.path.abspath(folder),
    }
    return {role: value for role, value in settings.items() if value is not None}


def _check_authority_folder(folder: str) -> None:
    """Refuse a folder of authorities that another user could change. Root or this user must own it, and it must not
    be open to every user. A link to it, such as ``/etc/ssl/certs`` on some Linux systems, is followed when root or
    this user made the link.

    The TLS library reads that folder again for each connection, so another user could otherwise add an authority
    after the CLI checked it.
    """
    try:
        named, target = os.lstat(folder), os.stat(folder)
    except OSError as exc:
        raise UsageError(f"{CA_FOLDER_VARIABLE} names no folder of certificate authorities.") from exc
    # A link's own mode means nothing (Linux shows every link as writable by all), so only its owner is checked.
    made_by_another_user = is_link(named) and sys.platform != "win32" and named.st_uid not in (os.geteuid(), 0)
    if made_by_another_user or not stat.S_ISDIR(target.st_mode) or writable_by_another_user(target):
        raise UsageError(f"{CA_FOLDER_VARIABLE} must name a folder that only root or this user can change.")


def proxy_for(host: str, environ: Mapping[str, str]) -> str | None:
    """The proxy for ``host``, or ``None`` when no proxy is set or ``host`` is reached directly."""
    if bypassed(host, next((environ[name] for name in NO_PROXY_VARIABLES if environ.get(name)), "")):
        return None
    return _proxy(PROXY_VARIABLES, environ)


def _proxy(variables: tuple[str, ...], environ: Mapping[str, str]) -> str | None:
    """The proxy the first of ``variables`` that is set names, registered as a secret; ``None`` when none is set.

    Spaces around the address are dropped. The error of a library that cannot read the address can repeat it with its
    password, so that error is dropped, never chained.
    """
    variable = next((name for name in variables if environ.get(name, "").strip()), None)
    if variable is None:
        return None
    proxy = environ[variable].strip()
    try:
        get_sensitive_filter().add_value(proxy)
        parsed = urlsplit(proxy)
        if parsed.scheme not in _PROXY_SCHEMES:
            raise UsageError(f"{variable} must be an http:// or https:// proxy.")
        # Reading the port checks it. The connection library refuses a character that cannot be printed.
        named = bool(parsed.hostname) and parsed.port != 0 and proxy.isprintable()
    except ValueError:
        named = False
    # A "/", "?" or "#" in a password must be percent-encoded. Otherwise the user name is read as the host.
    if not named or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise UsageError(
            f"{variable} is not a proxy address the CLI can read. Write it as http://host:port, and percent-encode "
            "special characters in a password."
        )
    return proxy


def bypassed(host: str, no_proxy: str) -> bool:
    """Whether ``host`` is one of the hosts, or under one of the domains, that ``no_proxy`` lists.

    An entry may carry a port, which is ignored. Address ranges are not read, so a host they cover still goes
    through the proxy.
    """
    for part in no_proxy.split(","):
        entry = part.strip().lower().rstrip(".").lstrip(".").rsplit(":", 1)[0]
        if entry == "*" or (entry and (host == entry or host.endswith(f".{entry}"))):
            return True
    return False
