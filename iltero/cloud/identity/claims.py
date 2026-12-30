"""Reading the claims of an identity token, without checking its signature.

The server checks every identity token's signature. The CLI only reads a
claim of a token it fetched itself, to compare the job the server verified
with the job the token names. A claim read here is never trusted for more.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from iltero.cloud.credentials import IdentityToken
from iltero.core.validation import CI_JOB_ID_PATTERN


def token_claims(token: IdentityToken) -> dict[str, Any]:
    """The claims in the token's payload, or no claims when the payload cannot be read."""
    payload = token.reveal().split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return {}
    return claims if isinstance(claims, dict) else {}


def job_number(claims: dict[str, Any], claim: str) -> str | None:
    """``claim`` as a CI job's number: a positive whole number, written as text. ``None`` otherwise."""
    value = claims.get(claim)
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    return value if isinstance(value, str) and CI_JOB_ID_PATTERN.fullmatch(value) else None
