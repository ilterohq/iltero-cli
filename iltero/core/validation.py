"""Identifier validators for values that come from flags, config or tool output.

Each validator returns the normalised value or raises :class:`UsageError`
naming the field. The patterns are deliberately narrow: an identifier that
reaches a file name, a runner output or a log line must not be able to carry
path separators, control characters or a newline.
"""

from __future__ import annotations

import re
from typing import Any

from iltero.core.exceptions import UsageError

# Matched with ``fullmatch`` so a trailing newline can never slip past ``$``.
UUID_PATTERN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
# Unit names: letters, digits, underscore, hyphen (1-64);
# never starting with a hyphen, so a value can never read as a flag.
RESOURCE_ID_PATTERN = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}")
# The unit a run uses when none is named. It stands for the whole configuration a plan is made from.
# Terraform, for example, calls that the root module. A project that lists its units may not use it.
DEFAULT_UNIT = "root"
# URL-safe slug: lowercase letters, digits and inner hyphens, 1-63 characters
SLUG_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# Git branch and tag names (simplified); never starting with a hyphen. A
# branch name may contain ``/`` and is therefore never used as a path component.
BRANCH_PATTERN = re.compile(r"[a-zA-Z0-9._/][a-zA-Z0-9._/-]{0,199}")
# Git commit SHA (short or full)
COMMIT_SHA_PATTERN = re.compile(r"[0-9a-f]{7,40}", re.IGNORECASE)

# Names Windows refuses as a file or directory, whatever the extension. An
# identifier that becomes a path component must not be one of them, or the
# run fails on one platform with an error that looks transient.
# This layer holds no contract import, so a test outside it holds this list to the contract's.
WINDOWS_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul", *(f"com{n}" for n in range(10)), *(f"lpt{n}" for n in range(10))}
)


def _validate(value: str, field: str, pattern: re.Pattern[str], rule: str, *, lower: bool = False) -> str:
    if not value or not value.strip():
        raise UsageError(f"{field}: The value cannot be empty.")
    value = value.strip().lower() if lower else value.strip()
    if not pattern.fullmatch(value):
        raise UsageError(f"{field}: The value {rule}.")
    return value


def _validate_path_component(value: str, field: str, pattern: re.Pattern[str], rule: str, *, lower: bool) -> str:
    value = _validate(value, field, pattern, rule, lower=lower)
    if value.lower() in WINDOWS_RESERVED_NAMES:
        raise UsageError(f"{field}: The value is a reserved device name on Windows.")
    return value


_RESOURCE_ID_RULE = "must have 1 to 64 letters, digits, underscores or hyphens, and must not start with a hyphen"
# Every time a record carries is written this one way, so every time given on the
# command line is too. This layer holds no contract import, so the shape is written
# here and a test outside this layer holds it to the contract's.
TIMESTAMP_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z")
_TIMESTAMP_RULE = "must be a UTC time written as 2026-12-31T00:00:00.000Z"


def in_pairs(left: list[str], right: list[Any], *, left_flag: str, right_flag: str) -> list[tuple[str, Any]]:
    """Two repeatable options read as one list of pairs, matched by the order they were given. A name may repeat.

    A command line has no way to say that two repeatable options belong
    together, so every pair of them in this CLI needs the same rules and the
    same sentences: the counts match, and what comes out is the pairs in order.
    Saying it once keeps the wording the same wherever a user meets it.
    """
    if len(left) != len(right):
        raise UsageError(f"Give {left_flag} and {right_flag} in pairs. You gave {len(left)} and {len(right)}.")
    return list(zip(left, right, strict=True))


def paired_once_each(
    left: list[str], right: list[Any], *, left_flag: str, right_flag: str, subject: str
) -> list[tuple[str, Any]]:
    """Two repeatable options read as one list of pairs, as ``in_pairs`` reads them, where no name is given twice."""
    pairs = in_pairs(left, right, left_flag=left_flag, right_flag=right_flag)
    repeated = sorted({value for value in left if left.count(value) > 1})
    if repeated:
        raise UsageError(f"{left_flag}: Given more than once: {', '.join(repeated)}. Give one {subject}.")
    return pairs


def validate_uid(value: str, *, field: str) -> str:
    """Return ``value`` as a lowercase uid: the UUID an object's own id is written as, such as a Kubernetes uid."""
    return _validate(value, field, UUID_PATTERN, "must be a uid, written as a UUID", lower=True)


def validate_organization_id(value: str, *, field: str) -> str:
    """Return ``value`` as a lowercase organization id, which is written as a UUID."""
    return _validate(value, field, UUID_PATTERN, "must be an organization id, written as a UUID", lower=True)


def validate_run_id(value: str, *, field: str) -> str:
    """Return ``value`` as a lowercase run id, which is written as a UUID."""
    return _validate(value, field, UUID_PATTERN, "must be a run id, written as a UUID", lower=True)


def validate_timestamp(value: str, *, field: str) -> str:
    """Return ``value`` as a UTC timestamp the way every time in a record is written."""
    return _validate(value, field, TIMESTAMP_PATTERN, _TIMESTAMP_RULE, lower=False)


def validate_unit_name(value: str, *, field: str) -> str:
    """Return ``value`` as a lowercase unit name.

    Lowercased because units of one run share an output directory: on a
    case-insensitive filesystem ``Network`` and ``network`` would be the same
    directory and the second unit would overwrite the first's record.
    """
    return _validate_path_component(value, field, RESOURCE_ID_PATTERN, _RESOURCE_ID_RULE, lower=True)


def validate_slug(value: str, *, field: str) -> str:
    """Return ``value`` as a lowercase URL-safe slug."""
    return _validate(
        value, field, SLUG_PATTERN, "must have 1 to 63 lowercase letters, digits and inner hyphens", lower=True
    )


def validate_branch_name(value: str, *, field: str) -> str:
    """Return ``value`` as a git branch or tag name."""
    stripped = value.strip()
    if ".." in stripped or stripped.startswith("/") or stripped.endswith("/"):
        raise UsageError(f"{field}: The value contains invalid characters.")
    return _validate(
        value,
        field,
        BRANCH_PATTERN,
        "must have only letters, digits, dots, underscores, hyphens and slashes, at most 200 characters",
    )


def validate_commit_sha(value: str, *, field: str) -> str:
    """Return ``value`` as a lowercase git commit SHA."""
    return _validate(
        value, field, COMMIT_SHA_PATTERN, "must be a Git commit id of 7 to 40 hexadecimal characters", lower=True
    )


# A number a CI system gives a job, as its identity token writes it: a positive whole number of at most 20 digits.
CI_JOB_ID_PATTERN = re.compile(r"[1-9][0-9]{0,19}")
