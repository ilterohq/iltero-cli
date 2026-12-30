"""The credentials the CLI sends to the server. Each kind is its own type, so one can never be sent in place of another.

A route names the one kind it accepts, and the transport takes only that
kind. mypy then refuses, for example, a run token on a route that needs the
job's identity token.

A credential is checked for its shape when it is made, and its value is
registered with the log filter at that moment. Printing one shows its kind
and ``[REDACTED]``, never the value. Only the transport reads the value.
"""

from __future__ import annotations

import re
from typing import ClassVar, Final, final

from iltero.core.exceptions import UsageError
from iltero.core.logging import get_sensitive_filter

# The longest identity token the CLI accepts. A CI system's token is a few kilobytes at most.
IDENTITY_TOKEN_MAX_LENGTH: Final = 8 * 1024
# A JSON Web Token (JWT): three base64url parts joined by dots. The last part may be empty only when
# the token is unsigned, and the server refuses those, so the CLI asks for all three.
_JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
# A run token is ``irt_`` and 32 random bytes in base64url without padding.
RUN_TOKEN_PATTERN: Final = r"^irt_[A-Za-z0-9_-]{43}$"  # noqa: S105 - the shape of a token, not a token
_REDACTED = "[REDACTED]"


class _Secret:
    """A value the CLI sends or hands on, but never shows."""

    __slots__ = ("_value",)
    # The name the CLI's list of server routes gives this kind, what a message calls it, and its shape.
    kind: ClassVar[str]
    label: ClassVar[str]
    shape: ClassVar[re.Pattern[str]]
    # A cap checked before the shape, for a shape that does not fix the length itself.
    max_length: ClassVar[int | None] = None

    def __init__(self, value: str) -> None:
        too_long = self.max_length is not None and len(value) > self.max_length
        if too_long or not self.shape.fullmatch(value):
            raise UsageError(f"The {self.label} is not in the expected format.")
        get_sensitive_filter().add_value(value)
        self._value = value

    def reveal(self) -> str:
        """The value itself, for the one place that sends it or hands it on."""
        return self._value

    def __repr__(self) -> str:
        return f"{type(self).__name__}({_REDACTED})"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return type(other) is type(self) and isinstance(other, _Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash((type(self), self._value))


@final
class IdentityToken(_Secret):
    """The token a CI system gives one job to prove which job it is. The CLI never sends one twice."""

    __slots__ = ()
    kind = "ci_identity_token"
    label = "CI identity token"
    shape = _JWT
    max_length = IDENTITY_TOKEN_MAX_LENGTH

    @classmethod
    def from_text(cls, text: str) -> IdentityToken:
        """The token as a pipe or a variable gives it: one trailing line break is allowed and removed."""
        if text.endswith("\r\n"):
            text = text[:-2]
        elif text.endswith("\n"):
            text = text[:-1]
        if not text:
            raise UsageError("No CI identity token was given.")
        return cls(text)


@final
class RunToken(_Secret):
    """The server's credential for one stage of one run. It is valid for a short time."""

    __slots__ = ()
    kind = "run_token"
    label = "run token"
    shape = re.compile(RUN_TOKEN_PATTERN)


@final
class CiTokenRequest(_Secret):
    """The credential a CI system gives a job to ask it for an identity token. It goes only to the CI system."""

    __slots__ = ()
    kind = "ci_token_request"
    label = "CI token-request credential"
    shape = re.compile(r"^[A-Za-z0-9._~+/=-]+$")
    max_length = IDENTITY_TOKEN_MAX_LENGTH


@final
class NoCredential:
    """What a route names when it is called with no credential, such as the download of a public file."""

    __slots__ = ()
    kind: ClassVar[str] = "none"


# The credentials a route may name. A route names exactly one.
Credential = IdentityToken | RunToken | CiTokenRequest | NoCredential
