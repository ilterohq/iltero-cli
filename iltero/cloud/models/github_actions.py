"""The CI job identity of GitHub Actions, as the server reports it. The CLI keeps this copy of the server's message.

GitHub Actions gives each job an identity token. Its claims name the
repository, the workflows, the branch or tag, the commit, the event, the
account that started the run, the CI run and attempt, the job, and the
runner. This module holds the shape of those claims as the server reports
them. Another CI system adds its own module and changes none here.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Commit, NoToken
from iltero_schemas.models.common.pipeline_definitions import PipelineDefinition
from pydantic import Field

from iltero.cloud.models.ci_job import JobKey

# The name the server gives the CI system GitHub Actions.
CI_PROVIDER: Final = "github_actions"
# The CI system's token issuer: an https host with an optional short path, such as
# https://token.actions.githubusercontent.com.
ISSUER_PATTERN = r"^https://[a-z0-9-]+(\.[a-z0-9-]+)+(/[A-Za-z0-9_-]{1,64}){0,4}$"
# The token's subject: the CI system's own name for the job, such as repo:acme/app:environment:production.
# An environment's name may hold spaces.
SUBJECT_PATTERN = r"^[A-Za-z0-9_.-]+:[A-Za-z0-9_./@:* -]+$"
# A repository as owner/name.
REPOSITORY_PATTERN = r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"
# A workflow file as owner/name/path@ref, or pinned to a full 40-character commit hash: owner/name/path@sha.
WORKFLOW_REF_PATTERN = r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:refs/[A-Za-z0-9_./-]+|[0-9a-f]{40})$"
# A Git reference such as refs/heads/main or refs/tags/v1.2.0.
REF_PATTERN = r"^refs/[A-Za-z0-9_./-]+$"
# What started the CI run, such as push or workflow_dispatch.
EVENT_PATTERN = r"^[a-z][a-z_]{0,63}$"
# A deployment environment's name as the CI system gives it; it may hold spaces.
ENVIRONMENT_PATTERN = r"^[A-Za-z0-9_.-][A-Za-z0-9_. -]{0,254}$"
# An account's login: letters, digits, hyphens, underscores and dots, as GitHub and GitHub Enterprise issue them,
# with the "[bot]" suffix GitHub gives an app's account.
ACTOR_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(\[bot\])?$"
# A positive number the CI system assigns, written as the CI system writes it: a decimal string.
NUMBER_PATTERN = r"^[1-9][0-9]{0,19}$"
CLAIM_MAX_LENGTH = 512

IssuerUrl = Annotated[str, Field(pattern=ISSUER_PATTERN, max_length=CLAIM_MAX_LENGTH), NoToken]
Subject = Annotated[str, Field(pattern=SUBJECT_PATTERN, max_length=CLAIM_MAX_LENGTH), NoToken]
Repository = Annotated[str, Field(pattern=REPOSITORY_PATTERN, max_length=CLAIM_MAX_LENGTH), NoToken]
WorkflowRef = Annotated[str, Field(pattern=WORKFLOW_REF_PATTERN, max_length=CLAIM_MAX_LENGTH), NoToken]
Ref = Annotated[str, Field(pattern=REF_PATTERN, max_length=CLAIM_MAX_LENGTH), NoToken]
Event = Annotated[str, Field(pattern=EVENT_PATTERN)]
DeploymentEnvironment = Annotated[str, Field(pattern=ENVIRONMENT_PATTERN), NoToken]
Number = Annotated[str, Field(pattern=NUMBER_PATTERN)]
Actor = Annotated[str, Field(pattern=ACTOR_PATTERN), NoToken]


class GithubActionsIdentity(StrictModel):
    """A GitHub Actions job, as the server verified it for one stage of a run."""

    provider: Literal["github_actions"]
    issuer: IssuerUrl
    subject: Subject
    repository: Repository
    # The two numbers stay the same when the repository or its owner is renamed, unlike the name.
    repository_id: Number
    repository_owner_id: Number
    # The workflow the run started from, and the workflow file that ran this job. They differ when
    # the job runs a workflow shared from another file or repository.
    workflow_ref: WorkflowRef
    job_workflow_ref: WorkflowRef
    # The commit of the workflow file that ran this job, so its exact content can be found.
    job_workflow_commit: Commit
    ref: Ref
    commit: Commit
    event: Event
    # The account that started the run (the token's actor claims), by its login and its id. The id stays the same
    # when the account is renamed, and a login may later name another account, so accounts are compared by the id.
    # It is not necessarily the commit's author or the change's approver, and it may be a bot. Who asked for a re-run
    # is not in the token, so on a re-run it may name the account that started the first attempt.
    actor: Actor
    # Null only when the CI system's token does not carry it.
    actor_id: Number | None
    # The deployment environment the job ran in; null when the job named none.
    environment: DeploymentEnvironment | None
    ci_run_id: Number
    ci_run_attempt: Number
    # The job that asked for the identity token, as the CI system numbers it (GitHub's check_run_id claim).
    # Null only when the CI system's token does not carry it: for example, a GitHub Enterprise Server that does not
    # issue it.
    ci_job_id: Number | None
    # Null when the token does not say which kind of runner ran the job.
    runner_environment: Literal["github-hosted", "self-hosted"] | None

    def job_key(self) -> JobKey:
        """The job this identity names: the run, its attempt and the job, by names every CI system shares."""
        return JobKey(self.provider, self.ci_run_id, int(self.ci_run_attempt), self.ci_job_id)

    def job_definition(self) -> PipelineDefinition:
        """The workflow file that ran this job, in the shape the server uses for a pipeline definition.

        The reference reads ``owner/name/path@ref``. When the job pins the file to a commit, the part after ``@`` is
        that commit, and the definition names no Git reference.
        """
        location, _, version = self.job_workflow_ref.rpartition("@")
        owner, name, path = location.split("/", 2)
        # The reference's pattern allows a Git reference (refs/...) or a full commit, nothing else.
        pinned = not version.startswith("refs/")
        return PipelineDefinition(
            repository=f"{owner}/{name}", path=path, ref=None if pinned else version, commit=self.job_workflow_commit
        )
