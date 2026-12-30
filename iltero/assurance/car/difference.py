"""One thing a record says that checking it does not bear out."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Difference:
    """One verdict that did not come out the same, or one claim the record's own evidence does not bear out."""

    # The stage the difference is in, as the record names it (``plan``, ``post_deploy``).
    stage: str
    # The assertion the difference is about. A difference about the record itself names what it is
    # about instead: ``plan`` (the retained plan), ``deployment``, ``bindings``, or the stage.
    assertion_id: str
    subject: str | None
    field: str
    recorded: Any
    replayed: Any

    def __str__(self) -> str:
        where = f"{self.assertion_id} about {self.subject}" if self.subject else self.assertion_id
        return f"{self.stage}: {where}: {self.field} was {self.recorded!r}, replay gives {self.replayed!r}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "assertion": self.assertion_id,
            "subject": self.subject,
            "field": self.field,
            "recorded": self.recorded,
            "replayed": self.replayed,
        }
