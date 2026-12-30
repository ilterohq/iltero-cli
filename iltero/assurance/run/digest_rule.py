"""How a run names the plan it checked by a digest.

A run the server opened names each plan by a digest keyed with a key the server gives that run. Only someone who holds
that key can work it out again, and the record does not hold it. The same plan has another digest in each run. That
rule needs the key, so it lives with the server client. A local run has no key. It names each plan by the digest of the
plan as its record keeps it, with hidden values replaced, so a reader can work it out again from the kept copy.

A file the pipeline gave that the record keeps redacted, or never keeps, is named by a digest keyed with the run's key
in a run the server opened, and by no digest in a local run.

The state is never kept either. A run the server opened names it by the keyed digest of its bytes. A local run
names it by the digest of the state as the record's redaction policy leaves it, so a holder of the state can work
it out again.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Final, Protocol

from iltero_schemas.canonical import REDACTED_PLAN_DIGEST_VERSIONS, redacted_plan_digest_of_kept
from iltero_schemas.canonical.iac.state import REDACTED_STATE_DIGEST_VERSIONS
from iltero_schemas.models.iac.tool_names import IacTool


class DigestRule(Protocol):
    """The rule a run names its plans by."""

    def plan(self, tool: IacTool, document: Any, kept_copy: Callable[[], Any]) -> tuple[str, str]:
        """The digest of ``tool``'s plan ``document``, and the version of the rule that computed it.

        ``kept_copy`` gives the plan as the record keeps it, redacted. It is called only by a rule that needs it.
        """
        ...

    def given_file(self, plain: str) -> str | None:
        """How the record names a file the pipeline gave, from the plain digest of its bytes. The record keeps the file
        redacted, or never keeps it. ``None`` means the record names no digest of it."""
        ...

    def state(self, tool: IacTool, plain: str, redacted: Callable[[], str]) -> tuple[str, str]:
        """The digest of ``tool``'s state, and the version of the rule that computed it. ``plain`` is the digest of the
        state's bytes. ``redacted`` gives the digest of the state as the record's redaction policy leaves it. It is
        called only by a rule that needs it."""
        ...


class ToolRunDigests:
    """The rule of a local run: the digest of the plan as the record keeps it."""

    __slots__ = ()

    def plan(self, tool: IacTool, document: Any, kept_copy: Callable[[], Any]) -> tuple[str, str]:
        return redacted_plan_digest_of_kept(tool, kept_copy()), REDACTED_PLAN_DIGEST_VERSIONS[tool]

    def given_file(self, plain: str) -> str | None:
        # The record keeps such a file only redacted, or never, so it names it by no plain digest.
        return None

    def state(self, tool: IacTool, plain: str, redacted: Callable[[], str]) -> tuple[str, str]:
        return redacted(), REDACTED_STATE_DIGEST_VERSIONS[tool]


# The one rule of every local run. It holds nothing, so one object serves them all.
TOOL_RUN_DIGESTS: Final = ToolRunDigests()
