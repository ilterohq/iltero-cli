"""Whether the server's answer is for the job the CLI runs in.

In each answer to a token request, the server names the CI job it verified:
the pipeline run, the attempt of it when the CI system numbers attempts, and,
when the CI system's identity token says so, the job itself. The CLI compares
them with the job it runs in: the pipeline run and attempt as the CI system
describes them, and the job's own number as the identity token the CLI fetched
from the CI system itself names it. It refuses an answer for another job, and
warns when it could not compare the job itself. This is a check of
consistency. The server's own record of its answer is what binds it to a job.
"""

from __future__ import annotations

from collections.abc import Mapping

from iltero.cloud.identity.job_identity import JobIdentity
from iltero.cloud.models.ci_identity import CiIdentity
from iltero.core.ci import detect_provider
from iltero.core.exceptions import SourceNotIdentifiedError


def check_job(environ: Mapping[str, str], verified: CiIdentity, identity: JobIdentity) -> str | None:
    """Raise unless this job is the one the server verified. Return a warning when the job itself was not compared.

    ``identity`` is the identity token the CLI sent, with the job it names when the CLI fetched it itself.
    """
    provider = detect_provider(environ)
    job = verified.job_key()
    mine = None if provider is None else (provider.name, provider.run_id(environ), provider.attempt(environ))
    # A CI system that numbers attempts must name one on both sides. Two missing attempts are not a match.
    unnumbered = provider is not None and provider.counts_attempts and job.attempt is None
    if mine != (job.provider, job.run_id, job.attempt) or unnumbered:
        issued_to = (
            f"pipeline run {job.run_id}"
            if job.attempt is None
            else f"attempt {job.attempt} of pipeline run {job.run_id}"
        )
        raise SourceNotIdentifiedError(f"The server answered for {issued_to}, not for this job.")
    if job.job_id is None:
        return None
    if identity.job_id is None:
        return (
            f"The server verified job {job.job_id}. The CLI did not fetch this job's identity token itself, or the "
            "token names no job, so only the pipeline run and attempt were checked."
        )
    if identity.job_id != job.job_id:
        raise SourceNotIdentifiedError(f"The server answered for job {job.job_id}, not for job {identity.job_id}.")
    return None
