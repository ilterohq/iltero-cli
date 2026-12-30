"""The reply a check reads that a pipeline cannot state about itself.

Some checks need to know who approved the change, which exceptions are in
force, and what earlier evaluations found. A build's checks and a change's
pre-deploy checks need the CI job the server verified for the stage's own job.
Only the server that
opened the run can say these things. Each part is what the server sent, or
the contract's unknown marker when the server could not supply it. A check
that reads a marker comes out ``unknown``, never ``fail``. An empty list of
approvals would say "there is no approval", which is not what happened.
A build's checks also read what the server found when it checked the build's
attestation, a signed statement of how the image was built. An image
deployment's checks read the build of the image that the server accepted for
the environment, or none when it accepted none. A change's pre-deploy checks
also read whether every commit the change ships was reviewed.

A stage that reads nothing from the server's reply, and every stage of a run this CLI opened
on its own, holds ``NO_REPLY``: every part a marker, from nowhere. No local
file can supply them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from iltero_schemas.models.common.commit_review import CommitReview
from iltero_schemas.models.common.event import ServedBy
from iltero_schemas.models.common.fields import parse_timestamp
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.common.server_held_parts import (
    Approval,
    AttestationOutcome,
    EarlierEvaluation,
    VerifiedSource,
)
from iltero_schemas.models.common.unknown_markers import NotReadByTheStage, NotSuppliedByTheServer
from iltero_schemas.models.iac.apply_job_details import ApplyJobDetails, apply_job_timing
from iltero_schemas.models.image.deploy import AcceptedBuild
from pydantic import BaseModel

from iltero.core.exceptions import IntegrityError

# What a part only the server holds reads as when no server supplied it.
NOT_SUPPLIED: Final = NotSuppliedByTheServer.model_validate({"__unknown": True, "reason": "not_supplied_by_the_server"})
# What a stage keeps in place of a part of the reply when none of its evaluations read an input that carries it.
NOT_READ: Final = NotReadByTheStage.model_validate({"__unknown": True, "reason": "not_read_by_the_stage"})


@dataclass(frozen=True)
class StageReply:
    """The reply one stage reads, where it came from, and the change it was issued for.

    Each part is what the server sent, or the unknown marker when the server could not supply it. A part that does not
    apply to the kind of run, such as a build run's approvals, also holds the marker. No check of that kind of run
    reads it.
    """

    approvals: list[Approval] | NotSuppliedByTheServer
    evaluations: list[EarlierEvaluation] | NotSuppliedByTheServer
    # The CI job identity the server verified for the stage's own job, with its pipeline definitions. That job is the
    # build job at a build's plan stage, and the job that applies or deploys at pre-deploy. It is the unknown marker
    # when no server opened the run or the server could not supply it.
    verified_source: VerifiedSource | NotSuppliedByTheServer
    # What the server found when it checked the build's attestation, which a build's checks read.
    attestation_outcome: AttestationOutcome | NotSuppliedByTheServer
    # The build of the image the server accepted for the environment, which an image deployment's record names. It is
    # ``None`` when the server accepted no build, and when no server sent the reply.
    accepted_build: AcceptedBuild | None
    # Whether every commit the change ships was reviewed, which a change's pre-deploy checks read.
    commit_review: CommitReview | NotSuppliedByTheServer
    # What the server says about the job that applies an infrastructure change, which its pre-deploy checks read.
    apply_job_details: ApplyJobDetails | NotSuppliedByTheServer
    served_by: ServedBy
    # The digest of the change the server issued the reply for. ``None`` when no server sent it.
    change_digest: str | None
    # The digest of the reply as the CLI parsed it; ``None`` when no server sent one.
    digest: str | None
    # When the server issued the reply; ``None`` when no server sent one.
    issued_at: str | None

    def parts(self, *, apply_job: bool) -> dict[str, Any]:
        """The parts a change's pre-deploy input holds. They include the verified source, which is the unknown marker
        in a run no server opened. With ``apply_job``, which only an infrastructure change's input carries, they also
        include the details of the job that applies the change, and what the contract works out from them and the
        approvals."""
        parts = {
            "evaluations": _dump(self.evaluations),
            "approvals": _dump(self.approvals),
            "commit_review": self.commit_review.model_dump(mode="json", by_alias=True),
            "verified_source": self.verified_source.model_dump(mode="json", by_alias=True),
        }
        if apply_job:
            timing = apply_job_timing(self.apply_job_details, self.approvals)
            parts["apply_job_details"] = self.apply_job_details.model_dump(mode="json", by_alias=True)
            parts["apply_job_timing"] = timing.model_dump(mode="json", by_alias=True)
        return parts

    def check_change(self, change_digest: str) -> None:
        """Raise unless the reply was issued for this change. A reply no server sent names no change."""
        if self.change_digest is not None and self.change_digest != change_digest:
            raise IntegrityError(
                f"The server sent its reply for change {self.change_digest}, but this unit's change is {change_digest}."
            )

    def check_decided_by(self, reference_time: ReferenceTime) -> None:
        """Raise unless the server decided the commit review no later than the stage's reference time.

        A record keeps a review only when it was decided by then. The reference time is the time the server issued its
        reply, or otherwise the runner's clock when the stage started. On the runner's clock, a
        review decided later most likely means that clock is behind the server's. Either way the stage stops before it
        evaluates anything.
        """
        review = self.commit_review
        if isinstance(review, NotSuppliedByTheServer):
            return
        if parse_timestamp(review.decided_at) <= parse_timestamp(reference_time.value):
            return
        message = (
            f"The server decided the commit review at {review.decided_at}, after this stage's reference time "
            f"{reference_time.value}"
        )
        if reference_time.source == "runner_clock":
            raise IntegrityError(f"{message}, which the runner's clock gave. Check that the runner's clock is right.")
        raise IntegrityError(f"{message}, which the server gave with its reply.")

    def check_approvals(self, change_digest: str, run_id: str) -> None:
        """Raise unless every approval the server sent is of this unit's change or of this run.

        A record lists the approvals its checks read, and each must be of its own change or run. An approval of
        anything else was issued for another change, so the stage stops rather than read it. So does an approval
        sent twice, because a record lists each approval once.
        """
        if isinstance(self.approvals, NotSuppliedByTheServer):
            return
        ids = [approval.id for approval in self.approvals]
        if len(set(ids)) != len(ids):
            raise IntegrityError("The server sent the same approval twice.")
        for approval in self.approvals:
            subject = approval.subject
            own = subject.digest == change_digest if subject.kind == "change" else subject.id == run_id
            if not own:
                raise IntegrityError(f"The server sent approval {approval.id}, which is for a different change or run.")


def _dump(part: list[Any] | NotSuppliedByTheServer) -> Any:
    """A part of the reply as an evaluation input holds it: the list of items, or the marker."""
    if isinstance(part, BaseModel):
        return part.model_dump(mode="json", by_alias=True)
    return [item.model_dump(mode="json", by_alias=True) for item in part]


def kept_part(given_parts: dict[str, Any], part: str, events: list[dict[str, Any]]) -> Any:
    """What a pre-deploy stage keeps of one part of the reply its inputs carry, such as its approvals.

    The stage keeps the part as every input holds it. When none of its evaluations read an input, it keeps the
    marker that says so. When its evaluations read inputs but none read parts from the server, it keeps the unknown
    marker, because then no check read the server's part.
    """
    provenances = [event["provenance"] for event in events]
    if not any(p["input_digest"] is not None and p["served_by"] is not None for p in provenances):
        return NOT_READ.model_dump(mode="json", by_alias=True)
    if not any(provenance["served_by"] == "server" for provenance in provenances):
        return NOT_SUPPLIED.model_dump(mode="json", by_alias=True)
    return given_parts[part]


def kept_apply_job_details(given_parts: dict[str, Any], events: list[dict[str, Any]]) -> Any:
    """What a pre-deploy stage keeps of the details of the job that applies the change its inputs carry.

    The stage keeps them as every input holds them when a check read the server's reply in an input. Otherwise it keeps
    the unknown marker. Unlike the approvals, they never take the ``not_read_by_the_stage`` marker. The contract allows
    only the details of the job that applies the change, or the ``not_supplied_by_the_server`` marker, here.
    """
    provenances = [event["provenance"] for event in events]
    if any(p["input_digest"] is not None and p["served_by"] == "server" for p in provenances):
        return given_parts["apply_job_details"]
    return NOT_SUPPLIED.model_dump(mode="json", by_alias=True)


# The reply of a stage that no server supplied. Every part is unknown, and the reply comes from nowhere.
NO_REPLY: Final = StageReply(
    approvals=NOT_SUPPLIED,
    evaluations=NOT_SUPPLIED,
    verified_source=NOT_SUPPLIED,
    attestation_outcome=NOT_SUPPLIED,
    accepted_build=None,
    commit_review=NOT_SUPPLIED,
    apply_job_details=NOT_SUPPLIED,
    served_by="none",
    change_digest=None,
    digest=None,
    issued_at=None,
)
