"""Give a recorded stage the counts of another outcome, with the verdict and evidence status the contract gives them.

A test that needs a stage which failed, or which made every check, starts from a real record and changes only its
status counts. The verdict and the evidence status are then recomputed by the contract's one rule, so the stage
stays one the contract accepts.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.car import StageRecord
from iltero_schemas.models.common.coverage import STATUSES, stage_outcome

from iltero.core.exit_codes import ExitCode

# The one status count that gives each exit code. Every other evaluation passes.
_STATUS_OF = {
    ExitCode.OK: None,
    ExitCode.ASSERTION_FAILED: "fail",
    ExitCode.INDETERMINATE: "unknown",
    ExitCode.EVALUATOR_ERROR: "error",
    ExitCode.COVERAGE_GAP: "not_evaluated",
}


def with_outcome(entry: StageRecord, code: ExitCode, **coverage: Any) -> StageRecord:
    """``entry`` with status counts that give ``code``, ``coverage`` changes made, and the outcome they give."""
    counts = dict.fromkeys(STATUSES, 0)
    status = _STATUS_OF[code]
    if status is not None:
        counts[status] = 1
    counts["pass"] = entry.coverage.evaluations - sum(counts.values())
    changed = entry.coverage.model_copy(update={"status_counts": counts, **coverage})
    outcome = stage_outcome(changed)
    return entry.model_copy(
        update={"coverage": changed, "verdict": outcome.verdict, "evidence_status": outcome.evidence_status}
    )
