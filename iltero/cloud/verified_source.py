"""Checks of the CI job the server says it verified against the job that is running.

The server verifies the CI job's identity and sends what it verified in a stage's reply. A job that finds the server
named another commit or CI run than its own stops, because the reply is then not about this job.
"""

from __future__ import annotations

from iltero_schemas.models.common.server_held_parts import VerifiedSource

from iltero.assurance.server_reply import StageReply
from iltero.cloud.models.ci_identity import CiIdentity
from iltero.core.exceptions import IntegrityError


def names_same_commit_and_run(verified: VerifiedSource, identity: CiIdentity) -> bool:
    """Whether the commit, the repository, the CI system and the CI run the server verified are the identity's."""
    job = identity.job_key()
    return (verified.commit, verified.repository_id, verified.ci_provider, verified.ci_run_id) == (
        identity.commit,
        identity.repository_id,
        job.provider,
        job.run_id,
    )


def check_own_job(reply: StageReply, identity: CiIdentity) -> None:
    """Raise unless the job the server verified for the stage is this job. A reply without a verified source passes.

    At the pre-deploy stage the server verifies the job that applies or deploys the change, which is the job that
    asks. So its CI run, its attempt and its pipeline definition (repository, path, Git reference and commit) must be
    this job's as well.
    """
    verified = reply.verified_source
    if not isinstance(verified, VerifiedSource):
        return
    attempt = identity.job_key().attempt
    if not names_same_commit_and_run(verified, identity) or verified.ci_run_attempt != attempt:
        raise IntegrityError("The server verified a different CI job for this stage from this job.")
    if verified.job_definition != identity.job_definition():
        raise IntegrityError(
            "The server verified a pipeline definition for this stage's job that differs from this job's."
        )
