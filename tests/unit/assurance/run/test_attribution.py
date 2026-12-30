"""The commit, the environment and the executor are found, never guessed."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.ci import CI_SYSTEMS as CONTRACT_CI_PROVIDERS
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinition
from iltero_schemas.vectors import VECTORS

from iltero.assurance.run.attribution import (
    check_same_project,
    environment_of,
    executor_of,
    placement_of,
    project_tree_of,
    scope_of,
    source_of,
)
from iltero.assurance.run.served_environment import ServedEnvironment
from iltero.config.load import load
from iltero.core.ci import CI_PROVIDERS
from iltero.core.exceptions import IntegrityError, SourceNotIdentifiedError, UsageError
from tests.conftest import git_project, github_event

COMMIT = "c" * 40


def _source(branch: str | None) -> Source:
    ref = None if branch is None else {"type": "branch", "name": branch}
    return Source.model_validate({"vcs": "git", "commit": {"sha": COMMIT}, "ref": ref})


def test_the_source_is_the_tree_s_commit_and_branch(tmp_path: Path, scratch: Path) -> None:
    project = git_project(tmp_path / "project")
    source = source_of(placement_of(project), scratch=scratch)
    assert len(source.commit.sha) == 40 and source.ref is not None
    assert (source.ref.type, source.ref.name) == ("branch", "main")


def test_a_run_on_a_machine_names_the_origin_remote_and_is_never_a_pull_request(tmp_path: Path, scratch: Path) -> None:
    project = git_project(tmp_path / "project")
    assert source_of(placement_of(project), scratch=scratch).repository is None
    subprocess.run(["git", "remote", "add", "origin", "git@git.example.test:acme/infra.git"], cwd=project, check=True)
    source = source_of(placement_of(project), scratch=scratch)
    assert source.repository is not None and source.repository.name == "acme/infra"
    assert source.pull_request is None


def test_a_ci_job_names_its_repository_and_its_pull_request(
    tmp_path: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = git_project(tmp_path / "project")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/platform-infra")
    github_event(tmp_path, monkeypatch, {"pull_request": {"number": 842}})
    source = source_of(placement_of(project), scratch=scratch)
    assert source.model_dump(include={"repository", "pull_request"}) == {
        "repository": {"name": "acme/platform-infra"},
        "pull_request": {"id": "842"},
    }


def test_a_ci_job_that_names_no_repository_falls_back_to_the_origin_remote(
    tmp_path: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = git_project(tmp_path / "project")
    subprocess.run(
        ["git", "remote", "add", "origin", "https://git.example.test/acme/infra.git"], cwd=project, check=True
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    github_event(tmp_path, monkeypatch, {"ref": "refs/heads/main"})
    source = source_of(placement_of(project), scratch=scratch)
    assert source.repository is not None and source.repository.name == "acme/infra"
    assert source.pull_request is None


def test_a_repository_name_the_record_format_refuses_is_an_attribution_error(
    tmp_path: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = git_project(tmp_path / "project")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/" + "x" * 1000)
    github_event(tmp_path, monkeypatch, {})
    with pytest.raises(SourceNotIdentifiedError, match="record format does not accept"):
        source_of(placement_of(project), scratch=scratch)


def test_the_environment_flag_wins_then_the_project_rules_then_nothing(tmp_path: Path) -> None:
    loaded = load(git_project(tmp_path / "project"))
    assert environment_of("production", _source("feature"), loaded) == "production"
    assert environment_of(None, _source("main"), loaded) == "production"
    with pytest.raises(SourceNotIdentifiedError, match="cannot tell the environment"):
        environment_of(None, _source("feature"), loaded)
    with pytest.raises(SourceNotIdentifiedError, match="cannot tell the environment"):
        environment_of(None, _source(None), loaded)
    with pytest.raises(SourceNotIdentifiedError, match="cannot tell the environment"):
        environment_of(None, _source("main"), None)


def test_an_environment_flag_must_name_one_the_project_declares(tmp_path: Path) -> None:
    """A misspelt name is refused rather than recorded. Without a configuration, any name is taken."""
    loaded = load(git_project(tmp_path / "project"))
    with pytest.raises(UsageError, match="declares no such environment. It declares: production"):
        environment_of("prodution", _source("main"), loaded)
    assert environment_of("staging", _source("main"), None) == "staging"


def test_the_executor_is_a_person_unless_a_provider_says_otherwise(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("CI", "GITHUB_ACTIONS", "GITHUB_RUN_ID", "GITLAB_CI"):
        monkeypatch.delenv(name, raising=False)
    assert executor_of().model_dump() == {"type": "human", "provider": "local", "ci_run_id": None}
    monkeypatch.setenv("GITLAB_CI", "true")
    assert executor_of().model_dump() == {"type": "workload", "provider": "ci", "ci_run_id": None}
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_RUN_ID", "12345")
    assert executor_of().model_dump() == {"type": "workload", "provider": "github_actions", "ci_run_id": "12345"}


def test_every_ci_provider_records_a_name_the_contract_knows() -> None:
    """``core`` cannot import the contract, so this ties each recorded name to the contract's list."""
    assert set(CI_PROVIDERS) <= set(CONTRACT_CI_PROVIDERS)


def test_a_ci_system_the_record_format_does_not_name_is_an_attribution_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(CI_PROVIDERS["github_actions"], "name", "github-actions")
    with pytest.raises(
        SourceNotIdentifiedError, match="names this CI system 'github-actions', which the record format"
    ):
        executor_of()


ALLOWED = (
    AllowedPipelineDefinition(
        repository="acme/pipelines", path=".github/workflows/deploy.yml", ref="main", commit=None
    ),
)


@pytest.mark.parametrize("production", [True, False])
def test_a_run_the_server_opened_says_what_its_run_settings_say_about_production(production: bool) -> None:
    scope = scope_of("production", ServedEnvironment("production", production, ()))
    assert scope.model_dump(mode="json", by_alias=True)["environment"] == {
        "name": "production",
        "production": production,
        "allowed_pipeline_definitions": [],
    }


def test_a_run_the_server_opened_carries_the_pipeline_definitions_its_environment_allows() -> None:
    scope = scope_of("production", ServedEnvironment("production", True, ALLOWED))
    environment = scope.model_dump(mode="json", by_alias=True)["environment"]
    assert environment["allowed_pipeline_definitions"] == [
        {"repository": "acme/pipelines", "path": ".github/workflows/deploy.yml", "ref": "main", "commit": None}
    ]


def test_without_the_server_nothing_says_whether_the_environment_is_production_or_what_it_allows() -> None:
    """The unknown marker for both, never ``false`` or an empty list: a check that reads one comes out unknown."""
    environment = scope_of("production", None).model_dump(mode="json", by_alias=True)["environment"]
    marker = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    assert environment == {"name": "production", "production": marker, "allowed_pipeline_definitions": marker}


def _repository_with(root: Path, *projects: str) -> Path:
    """A git repository at ``root`` with a ``.iltero/config.yml`` in each of the ``projects`` folders."""
    for folder in projects:
        (root / folder / ".iltero").mkdir(parents=True)
        (root / folder / ".iltero" / "config.yml").write_text("version: 1\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def test_a_project_at_the_repository_s_root_sits_at_dot(tmp_path: Path) -> None:
    project = git_project(tmp_path / "project")
    placement = placement_of(project)
    assert placement.repository == project.resolve() and placement.project_directory == "."


def test_a_project_in_a_folder_of_its_repository_is_named_by_its_path_there(tmp_path: Path) -> None:
    """A repository may hold one project for each stack, each in its own folder."""
    repository = _repository_with(tmp_path / "repo", "infra/network", "infra/payments")
    placement = placement_of(repository / "infra" / "payments")
    assert placement.repository == repository.resolve() and placement.project_directory == "infra/payments"


def test_a_project_inside_another_project_s_folder_is_refused(tmp_path: Path) -> None:
    repository = _repository_with(tmp_path / "repo", ".", "infra/payments")
    with pytest.raises(UsageError, match="is inside the project at"):
        placement_of(repository / "infra" / "payments")


def test_a_project_in_no_repository_cannot_be_attributed(tmp_path: Path) -> None:
    (tmp_path / "loose").mkdir()
    with pytest.raises(SourceNotIdentifiedError, match="is not in a git repository"):
        placement_of(tmp_path / "loose")


def test_the_source_of_a_project_in_a_folder_is_its_repository_s_commit(tmp_path: Path, scratch: Path) -> None:
    project = git_project(tmp_path / "repo", folder="infra/payments")
    expected = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path / "repo", capture_output=True, text=True, check=True
    )
    assert source_of(placement_of(project), scratch=scratch).commit.sha == expected.stdout.strip()


def test_a_project_folder_the_commit_does_not_hold_is_refused(tmp_path: Path, scratch: Path) -> None:
    """A record names a folder at a commit, so a reader can find it there. A folder made after the commit cannot be."""
    repository = git_project(tmp_path / "repo", folder="infra/payments").parent.parent
    (repository / "infra" / "new" / ".iltero").mkdir(parents=True)
    (repository / "infra" / "new" / ".iltero" / "config.yml").write_text("version: 1\n", encoding="utf-8")
    with pytest.raises(
        SourceNotIdentifiedError, match="The commit does not hold the project folder infra/new as a folder"
    ):
        project_tree_of(placement_of(repository / "infra" / "new"), _head(repository), scratch=scratch)


@pytest.mark.skipif(os.name == "nt", reason="every user may write to a folder only on Linux and macOS")
def test_a_repository_every_user_may_write_to_is_refused_and_never_walked_past(tmp_path: Path) -> None:
    outer = _repository_with(tmp_path / "outer")
    shared = outer / "shared"
    shared.mkdir()
    subprocess.run(["git", "init", "-q", str(shared)], check=True)
    shared.chmod(0o777)
    with pytest.raises(UsageError, match="Every user may write to this folder"):
        placement_of(shared)


def test_a_project_folder_a_record_cannot_name_is_refused(tmp_path: Path) -> None:
    repository = _repository_with(tmp_path / "repo", "infra\u2215payments")
    with pytest.raises(UsageError, match="A record cannot name the project folder"):
        placement_of(repository / "infra\u2215payments")


def test_a_later_stage_refuses_the_record_of_another_project_folder(tmp_path: Path) -> None:
    """A repository may hold several projects. A later stage run in one of them never continues another's record."""
    car = CAR.model_validate_json((Path(str(VECTORS)) / "records" / "iac" / "local_run.json").read_bytes())
    assert car.subject.project_directory == "."
    repository = _repository_with(tmp_path / "repo", "infra/payments")
    check_same_project(car, repository)
    with pytest.raises(IntegrityError, match=r"The record is of the project in \., but this stage runs in .*payments"):
        check_same_project(car, repository / "infra" / "payments")


def _head(repository: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repository, capture_output=True, text=True, check=True
    ).stdout.strip()
