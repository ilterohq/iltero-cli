"""The redaction policy of a project: the contract's built-in rules plus what its configuration adds and exempts.

The rules themselves live in the contract package, so any tool that writes or checks a record can hide the same values
the same way.
"""

from __future__ import annotations

from iltero_schemas.redaction.common.paths import parse_path
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.config.schema import RedactionConfig


def policy_from_config(config: RedactionConfig | None) -> RedactionPolicy:
    """The policy for a project: the built-in rules plus what its configuration adds and exempts."""
    if config is None:
        return RedactionPolicy((), ())
    return RedactionPolicy(
        tuple(parse_path(path) for path in config.additional_paths),
        tuple((parse_path(entry.path), entry.reason) for entry in config.exempt_paths),
    )
