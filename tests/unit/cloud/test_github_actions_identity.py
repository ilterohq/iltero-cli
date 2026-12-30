"""Tests for how a GitHub Actions identity names the workflow file that ran its job."""

from __future__ import annotations

from iltero_schemas.models.common.pipeline_definitions import PipelineDefinition

from iltero.cloud.models.github_actions import GithubActionsIdentity
from tests.unit.cloud.conftest import COMMIT, run_answer


def _identity(job_workflow_ref: str) -> GithubActionsIdentity:
    claims = run_answer()["ci_identity"] | {"job_workflow_ref": job_workflow_ref}
    return GithubActionsIdentity.model_validate(claims)


def test_a_workflow_read_at_a_branch_names_its_reference() -> None:
    identity = _identity("acme/app/.github/workflows/deploy.yml@refs/heads/main")
    assert identity.job_definition() == PipelineDefinition(
        repository="acme/app", path=".github/workflows/deploy.yml", ref="refs/heads/main", commit=COMMIT
    )


def test_a_workflow_pinned_to_a_commit_names_no_reference() -> None:
    identity = _identity(f"acme/shared/.github/workflows/deploy.yml@{COMMIT}")
    assert identity.job_definition() == PipelineDefinition(
        repository="acme/shared", path=".github/workflows/deploy.yml", ref=None, commit=COMMIT
    )


def test_a_workflow_in_a_nested_folder_keeps_its_whole_path() -> None:
    identity = _identity("acme/app/ci/deploy/main.yml@refs/tags/v1.2.0")
    definition = identity.job_definition()
    assert (definition.repository, definition.path, definition.ref) == (
        "acme/app",
        "ci/deploy/main.yml",
        "refs/tags/v1.2.0",
    )
