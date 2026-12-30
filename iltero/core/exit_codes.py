"""The one exit-code table.

Every process exit goes through :class:`ExitCode`. A runner branches on the
number alone, so each code means exactly one thing and the table is closed:
no command, flag or environment variable adds a code or maps one to another
outside :func:`downgrade`.

Why the codes are split the way they are:

* ``1`` is always waivable under ``--advisory``; ``3`` only at the plan and
  pre-deploy stages, before anything is deployed. Anything that means "we did
  not actually check" therefore gets its own code: a required assertion that
  was never evaluated (``6``) has produced nothing to waive, and a stage
  required to evaluate no assertion is a visible failure (``6``), never a
  success with an empty summary. An assertion with no subject in scope had no
  check to make, so it counts as made; the evidence names that gap. That
  check lives where the verdict is computed, not in input validation: an input
  that parses but contains nothing must still not count as a pass.
* An unexpected crash is ``4``, never ``1``. The interpreter exits ``1`` on an
  unhandled exception, so every path out of the entry point — including the
  error printer itself — must resolve to a table code; an escape would be a
  waivable verdict by accident.
* ``6`` is a gap in what was attempted; ``4`` is a failure of what was
  attempted. When both occur the gap is reported and the per-assertion errors
  remain in the events.
* ``7`` means the record did not reach where it must be kept — a local write,
  an upload, or a fetch the session required — so the run must not be treated
  as evidenced. It is separate from ``4`` because the evaluator is not
  implicated; whatever was written locally before the failure is valid and is
  kept.
* ``8`` (no commit or environment to attribute to) is deterministic —
  re-running in the same environment fails identically — so it must not share
  a code with anything transient, or the operator is told to retry a condition
  that will never clear.
* ``9`` and ``10`` (integrity, replay) outrank every evaluation outcome: a
  verdict over inputs that cannot be trusted is not a verdict.
* Codes ``4``–``10`` are never downgradeable. Enforcement is a flag only,
  never an environment variable or a config key.
"""

from __future__ import annotations

from collections.abc import Iterable, Set
from enum import IntEnum


class ExitCode(IntEnum):
    """Process exit codes; the integer value is the contract."""

    OK = 0
    ASSERTION_FAILED = 1
    USAGE_ERROR = 2
    INDETERMINATE = 3
    EVALUATOR_ERROR = 4
    INVALID_INPUT = 5
    COVERAGE_GAP = 6
    RECORD_NOT_SAVED = 7
    SOURCE_NOT_IDENTIFIED = 8
    INTEGRITY_FAILED = 9
    REPLAY_MISMATCH = 10

    # Two local queries have their own small contract that a runner branches on: ``environment detect`` (matched /
    # no match / error) and ``record scope`` (in scope / out of scope / error). They are the only commands allowed
    # to exit 3 with this meaning.
    NO_MATCH = 3


# Highest first. When several conditions hold, the one earliest here wins:
# usage and input errors mean nothing ran; integrity and replay failures mean
# what ran cannot be trusted (and a record over rejected inputs must not be
# re-sent, so they outrank persistence); then persistence, attribution and
# coverage, then the evaluation outcome itself. The code recorded for a stage
# is the one computed here, before any waiver, next to the enforcement mode.
PRECEDENCE: tuple[ExitCode, ...] = (
    ExitCode.USAGE_ERROR,
    ExitCode.INVALID_INPUT,
    ExitCode.INTEGRITY_FAILED,
    ExitCode.REPLAY_MISMATCH,
    ExitCode.RECORD_NOT_SAVED,
    ExitCode.SOURCE_NOT_IDENTIFIED,
    ExitCode.COVERAGE_GAP,
    ExitCode.EVALUATOR_ERROR,
    ExitCode.INDETERMINATE,
    ExitCode.ASSERTION_FAILED,
    ExitCode.OK,
)

# The only codes any flag may turn into ``OK``.
DOWNGRADEABLE: frozenset[ExitCode] = frozenset({ExitCode.ASSERTION_FAILED, ExitCode.INDETERMINATE})


def highest(codes: Iterable[ExitCode]) -> ExitCode:
    """Return the code that wins under :data:`PRECEDENCE`.

    An empty input is a programming error and raises: with nothing to
    aggregate there is no verdict, and the absence of one must never read as
    ``OK``.
    """
    present = {ExitCode(code) for code in codes}
    if not present:
        raise ValueError("no exit codes to aggregate")
    return next(code for code in PRECEDENCE if code in present)


def downgrade(code: ExitCode, waived: Set[ExitCode]) -> ExitCode:
    """Map ``code`` to ``OK`` when it is in ``waived``.

    ``waived`` is what the caller's flag and stage allow — at most a subset of
    :data:`DOWNGRADEABLE`. Asking to waive anything else is a programming
    error, not a runtime condition, and raises.
    """
    if not waived <= DOWNGRADEABLE:
        raise ValueError(f"only {sorted(c.name for c in DOWNGRADEABLE)} may be waived, got {sorted(waived)}")
    return ExitCode.OK if ExitCode(code) in waived else code
