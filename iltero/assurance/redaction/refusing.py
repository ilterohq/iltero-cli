"""Redaction as the CLI applies it: the contract's ``redact``, with a tree it cannot report on refused as input.

The contract refuses to redact a tree that holds an object key shaped like a credential, or a path too deep or too
long to list in the report. A key is never hidden, so such a tree would keep the credential. The CLI then stops with
an input error that names what it was redacting.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from iltero_schemas.redaction.common.apply import NO_SHOWN_SETTINGS, Redacted, RedactionError, redact
from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.core.exceptions import InvalidInputError


def redact_or_refuse(
    tree: Any,
    marks: Sequence[Mark],
    policy: RedactionPolicy,
    *,
    subject: str,
    what: str,
    anchors: Sequence[TreePath],
    known_sensitive: Sequence[str],
    names: Sequence[TreePath],
    git_names: Sequence[TreePath] = (),
    shown_settings: Mapping[TreePath, str] = NO_SHOWN_SETTINGS,
) -> Redacted:
    """``tree`` redacted by ``policy``. ``what`` names the tree in the refusal, such as a file's path.

    ``names`` are the paths of the names an author chose in an infrastructure tool's plan. Pass the plan's own names
    for a plan, and an empty list for anything else. ``git_names`` are the paths of the names of Git branches and tags
    in ``tree``. Only the parts of an evaluation input hold any. ``shown_settings`` are the paths of the settings whose
    value is shown although their name reads like a credential's, each with its resource's type. Pass those of a tree
    that holds resource values, such as a plan.
    """
    try:
        return redact(
            tree,
            marks,
            policy,
            subject=subject,
            anchors=anchors,
            known_sensitive=known_sensitive,
            names=names,
            git_names=git_names,
            shown_settings=shown_settings,
        )
    except RedactionError as exc:
        raise InvalidInputError(f"{what}: {exc}") from None
