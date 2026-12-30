"""What a stage writes about itself in the record, besides its files and its events."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.reference_time import ReferenceTime

from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.provenance import compiler_block


@dataclass(frozen=True)
class StageRecord:
    """What a stage writes about itself, besides its files."""

    observed_at: str
    reference_time: ReferenceTime
    execution: dict[str, Any]
    compiled: CompiledSet
    # What redaction hid from the stage's inputs, as its report states it.
    redaction: dict[str, Any]
    # Where the stage's own files went, and the stage's own count and verdict.
    written: dict[str, Any]
    outcome: dict[str, Any]
    # The mode the stage's gate ran in. Only the plan and pre-deploy stages may be advisory.
    enforcement_mode: str
    # The checks that stop the stage in advisory mode, sorted; ``None`` at a stage after the deployment.
    checks_enforced_in_advisory_mode: list[str] | None
    # The approvals the stage's checks read, or the unknown marker; ``None`` at a stage whose inputs carry none.
    approvals: list[Any] | dict[str, Any] | None
    # The commit review the stage's checks read, or the unknown marker; ``None`` at a stage whose inputs carry none.
    commit_review: dict[str, Any] | None
    # The details of the job that applies the change the server sent, or the unknown marker, at the pre-deploy stage of
    # an infrastructure change. ``None`` at every other stage.
    apply_job_details: dict[str, Any] | None
    # What the plan stage's gate does with a check that read a value known only after the deployment: ``block`` on
    # it, or ``postpone`` it. ``None`` at every other stage.
    values_known_after_deployment: str | None
    # The checks the plan stage postponed until after the deployment, when it postpones them. ``None`` otherwise.
    postponed_checks: list[dict[str, Any]] | None
    # The exceptions the server served the stage and the failed results they cover, at the plan stage of a run the
    # server opened. ``None`` at every other stage and in a local run.
    served_exceptions: dict[str, Any] | None
    # What the post-verify stage redacted of the values after the apply its settling checks read. ``None`` when it
    # settled no check, and at every other stage.
    resource_redaction: dict[str, Any] | None

    def as_dict(self, stage: Stage) -> dict[str, Any]:
        return {
            "stage": stage.value,
            "observed_at": self.observed_at,
            "reference_time": self.reference_time.model_dump(mode="json"),
            "execution": self.execution,
            "enforcement_mode": self.enforcement_mode,
            "checks_enforced_in_advisory_mode": self.checks_enforced_in_advisory_mode,
            "approvals": self.approvals,
            "commit_review": self.commit_review,
            "apply_job_details": self.apply_job_details,
            "compiler": compiler_block(self.compiled),
            "excluded_assertions": [each.model_dump(mode="json") for each in self.compiled.excluded_assertions],
            "redaction": self.redaction,
            "values_known_after_deployment": self.values_known_after_deployment,
            "postponed_checks": self.postponed_checks,
            "served_exceptions": self.served_exceptions,
            "resource_redaction": self.resource_redaction,
            **self.written,
            # The stage's own count and verdict; the record's top level is its stages combined.
            "coverage": self.outcome["coverage"],
            "verdict": self.outcome["verdict"],
            "evidence_status": self.outcome["evidence_status"],
        }
