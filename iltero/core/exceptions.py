"""Errors that carry their exit code, and the message sanitiser they share.

Each subclass fixes one :class:`ExitCode` so that a failure's meaning is
decided where it is detected, not re-interpreted by whoever catches it.
Catching :class:`IlteroError` and re-raising as a different subclass would
relabel the condition (a transient failure as a permanent one, or the
reverse), so callers catch the specific class they can act on.

Every message passes through :func:`sanitize_error_message` before it is
stored, because messages are printed to logs that others read.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final

from iltero_schemas.redaction.common.credentials import (
    AWS_ACCESS_KEY_PREFIXES,
    CREDENTIAL_WORDS,
    ILTERO_TOKEN_PREFIXES,
    KEY_QUALIFIERS,
    VALUE_SHAPES,
)
from pydantic import ValidationError

from iltero.core.contract_words import contract_words
from iltero.core.exit_codes import ExitCode
from iltero.core.logging import get_sensitive_filter

_SHAPES = dict(VALUE_SHAPES)

# A JSON or form key that names a credential, with any prefix or suffix
# (``access_token``, ``client_secret``, ``apiKey``): the shared credential
# words and the qualified ``key`` forms.
_CRED_WORDS = "|".join(
    sorted(
        {word.replace("_", "[_-]?") for word in CREDENTIAL_WORDS}
        | {f"{qualifier}[_-]?key" for qualifier in KEY_QUALIFIERS}
    )
)
_CRED_KEY = rf"[A-Za-z0-9_-]*(?:{_CRED_WORDS})[A-Za-z0-9_-]*"

# Where a home folder's path may start: not inside a word or another path, except under a prefix that holds
# home folders.
_PATH_START = r"(?:(?<![\w.~-])|(?<=/mnt/[a-z])|(?<=/var)|(?<=/System/Volumes/Data))"

# Applied in order after the live filter. Home directories (a user name is
# personal data), well-known token shapes, authorization headers, JWTs, private
# key blocks, and credential fields as they appear in an echoed request or
# response body — JSON, a Python dict repr, or a query string.
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Hide a home folder only at the start of a path, or under a prefix that holds home folders (WSL's drives,
    # Fedora's /var/home, macOS's data volume). A folder named ``home`` deeper in another path stays as it is.
    (re.compile(rf"{_PATH_START}/Users/[^/\s]+"), "/Users/***"),
    (re.compile(rf"{_PATH_START}/home/[^/\s]+"), "/home/***"),
    # A Windows path may show its backslashes doubled, as the text of a Windows error does.
    (re.compile(rf"{_PATH_START}C:\\{{1,2}}Users\\{{1,2}}[^\\]+", re.IGNORECASE), r"C:\\Users\\***"),
    (re.compile(rf"\b({'|'.join(ILTERO_TOKEN_PREFIXES)})[A-Za-z0-9_-]+"), r"\1***"),
    (re.compile(r"\b(gh[pousr]_)[A-Za-z0-9]{20,}"), r"\1***"),
    (re.compile(rf"\b({'|'.join(AWS_ACCESS_KEY_PREFIXES)})[0-9A-Z]{{16}}\b"), r"\1***"),
    (re.compile(r"((?:Bearer|Basic)\s+)[A-Za-z0-9._=-]+", re.IGNORECASE), r"\1***"),
    (re.compile(r"(Authorization:\s*token\s+)[A-Za-z0-9._=-]+", re.IGNORECASE), r"\1***"),
    (_SHAPES["jwt"], "[JWT_REDACTED]"),
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.DOTALL),
        "[KEY_REDACTED]",
    ),
    (re.compile(rf"""(["']){_CRED_KEY}\1\s*[:=]\s*(["'])(?:[^"'\\]|\\.)*\2""", re.IGNORECASE), r"\1***\1: \2***\2"),
    (re.compile(rf"\b({_CRED_KEY})=[^&\s]+", re.IGNORECASE), r"\1=***"),
)

# Cap on a message shown to a user; one error must not bury the rest of the log.
_DEFAULT_MAX_LENGTH = 500
# Bound on what the patterns are run over at all, so an enormous input cannot
# turn sanitising into work.
_HARD_CAP = 64 * 1024

# Codes that are verdicts, not errors: no exception may carry one.
_VERDICT_CODES = frozenset({ExitCode.OK, ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE})


def sanitize_error_message(message: str, max_length: int = _DEFAULT_MAX_LENGTH) -> str:
    """Redact credentials and personal paths from ``message``, then truncate it.

    Redaction runs first: a value cut in half by the length cap would no
    longer match its registered form and its prefix would survive.
    """
    if not message:
        return "An error occurred"
    message = get_sensitive_filter().redact(message[:_HARD_CAP])
    for pattern, replacement in _PATTERNS:
        message = pattern.sub(replacement, message)
    if len(message) > max_length:
        message = message[:max_length] + "..."
    return message


class IlteroError(Exception):
    """Base of every error the CLI reports; carries the exit code."""

    code: ExitCode

    def __init__(self, message: str, code: ExitCode) -> None:
        if code in _VERDICT_CODES:
            raise ValueError(f"an error cannot carry verdict code {code.value}")
        self.message = sanitize_error_message(message)
        self.code = code
        # What the user does next, each printed on a line of its own, so the message's length limit never cuts it.
        self.next_steps: tuple[str, ...] = ()
        # Set by the server client on a failure of a request whose earlier attempt went out and got no answer.
        self.an_earlier_attempt_may_have_arrived = False
        super().__init__(self.message)


class UsageError(IlteroError):
    """Bad flags, malformed config, a flag outside its stage. Nothing ran; no record is written."""

    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.USAGE_ERROR)


class EvaluatorError(IlteroError):
    """The evaluator could not run or crashed; also the code for an unexpected exception."""

    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.EVALUATOR_ERROR)


class InvalidInputError(IlteroError):
    """An input file is unparsable, over a size cap, or is a symlink."""

    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.INVALID_INPUT)


class RecordNotSavedError(IlteroError):
    """A local write failed, or an upload or fetch failed under a session. Local outputs already written stay."""

    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.RECORD_NOT_SAVED)


class SourceNotIdentifiedError(IlteroError):
    """No commit or environment could be resolved where the record requires one.

    Deterministic: the same checkout fails identically, so this is never
    reported under a transient code. There is no value that both means
    "unattributed" and is accepted — the failure must surface, not become a
    record that looks complete and names nothing.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.SOURCE_NOT_IDENTIFIED)


class IntegrityError(IlteroError):
    """A digest, signature, MAC or trust-root check failed, or a verified artifact's contents break their contract.

    Outranks every evaluation outcome: re-running fetches the same bytes, so the operator action is to escalate.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message, ExitCode.INTEGRITY_FAILED)


# The most problems one message names, each with where it is. The message counts the others.
MAX_PROBLEMS_NAMED: Final = 10
# The most problems a message reads. A document with more is described by their count alone, so the message stays
# short however many problems a document holds.
MAX_PROBLEMS_READ: Final = 50
# The longest text a message shows for one problem. It is longer than the contract's longest refusal sentence, so a
# reason is never cut short. The message sanitiser's default length limit (``_DEFAULT_MAX_LENGTH``) caps the whole
# message, so a long message is still cut there.
MAX_PROBLEM_TEXT: Final = 400
# A location part a message may show as written: letters, digits, "_" and "-", at most 64. Any other part is
# shown as "?".
_PLAIN_KEY: Final = re.compile(r"[A-Za-z0-9_\-]{1,64}")
# How pydantic names one of its own rules: one of its rule names, then square brackets.
_RULE_LABEL: Final = re.compile(
    r"(?:function-(?:after|before|wrap|plain)|tagged-union|union|json-or-python|lax-or-strict|chain|nullable"
    r"|default|list|dict|set|frozenset|tuple|literal|(?:str-|int-|float-)?enum)\[.*\]",
    re.DOTALL,
)
# What a message says, in place of pydantic's own words, for each kind of problem whose words would repeat a value
# from the document. Each names only what the contract allows, taken from the problem's context.
_FIXED_MESSAGES: Final = {
    "union_tag_invalid": "the kind it names does not match any of the expected tags: {expected_tags}",
}
# Problems whose last location part is a key from the document that the contract does not name. The message names the
# part that holds the key, never the key, which could be any text.
_UNNAMED_KEY_PROBLEMS: Final = frozenset({"extra_forbidden"})
# The part pydantic puts after a map's key when the key itself breaks the rule. The message leaves that key out too.
_MAP_KEY: Final = "[key]"
# The largest number a message shows in a place. A number there is a position in a list, and no contract list is
# this long. A larger number is a map key the document chose.
_MAX_POSITION: Final = 1_000_000
# The words pydantic puts before the message of a rule the contract states itself.
_RULE_PREFIX: Final = "Value error, "


def _shown(part: int | str, shown: frozenset[str] | None) -> bool:
    """Whether a message may show one part of a place as written.

    A number is shown when it can be a position in a list. A word is shown when it is made of letters, digits, ``_``
    and ``-``, at most 64, and, unless ``shown`` is ``None``, is one of the words in ``shown``.
    """
    if isinstance(part, int):
        return 0 <= part < _MAX_POSITION
    return _PLAIN_KEY.fullmatch(part) is not None and (shown is None or part in shown)


def _place(location: tuple[int | str, ...], shown: frozenset[str] | None) -> str:
    """Where in the document one problem is, key by key, or ``input`` for the document itself.

    pydantic also names some of its own rules in the location, such as ``function-after[...]``. Those names say
    nothing about the document, so they are left out. Any part a message may not show is shown as ``?``.
    """
    parts = [
        str(part) if _shown(part, shown) else "?"
        for part in location
        if isinstance(part, int) or not _RULE_LABEL.fullmatch(part)
    ]
    return ".".join(parts) or "input"


def _location(error: Mapping[str, Any], *, show_document_keys: bool) -> tuple[int | str, ...]:
    """Where one problem is. Without ``show_document_keys``, a key the contract does not name is left out."""
    location: tuple[int | str, ...] = error["loc"]
    if show_document_keys:
        return tuple(part for part in location if part != _MAP_KEY)
    if error["type"] in _UNNAMED_KEY_PROBLEMS:
        location = location[:-1]
    return tuple(part for index, part in enumerate(location) if location[index + 1 : index + 2] != (_MAP_KEY,))


def _message(error: Mapping[str, Any]) -> str:
    """What one problem is, in the contract's words, cut to a bounded length."""
    fixed = _FIXED_MESSAGES.get(error["type"])
    message = str(error["msg"]) if fixed is None else fixed.format(**error.get("ctx", {}))
    return message.removeprefix(_RULE_PREFIX)[:MAX_PROBLEM_TEXT]


def contract_problems(exc: ValueError, *, show_document_keys: bool = False) -> str:
    """How this product talks about a document the shared contract refused: its first problems, each with its place.

    One sentence per problem, naming the field and the rule and nothing
    else — never the value that broke it, and never a link. What the caller
    does with it differs (a refused event is a defect here, a refused file
    is bad input), so raising is left to the caller; saying it is not.

    A place names only words a document model uses. A key the document chose, such as a key in a map, is shown as
    ``?``, because the document may come from someone else. ``show_document_keys`` is for the project's own files,
    which the user wrote: there, a plain key is shown, so the user can find it.
    """
    if not isinstance(exc, ValidationError):
        return str(exc)
    count = exc.error_count()
    if count > MAX_PROBLEMS_READ:
        return f"{count} problems"
    errors = exc.errors(include_url=False, include_input=False)
    shown = None if show_document_keys else contract_words()
    named = "; ".join(
        f"{_place(_location(error, show_document_keys=show_document_keys), shown)}: {_message(error)}"
        for error in errors[:MAX_PROBLEMS_NAMED]
    )
    more = count - MAX_PROBLEMS_NAMED
    return named if more <= 0 else f"{named}; and {more} more"
