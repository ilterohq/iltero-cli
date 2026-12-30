"""Who, what and where: the commit, the environment and the executor a record is attributed to.

A record that names no commit or no environment is not evidence of a
change, so neither is ever guessed: the commit comes from the evaluated
tree's git, the environment from the flag or from the project's branch
rules, and when neither yields one the run stops with an attribution
failure — deterministic, never transient. The executor is a person on a
machine unless a CI provider says otherwise.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.common.fields import DirectoryPath
from pydantic import TypeAdapter, ValidationError

from iltero.assurance.run.served_environment import ServedEnvironment
from iltero.assurance.server_reply import NOT_SUPPLIED
from iltero.config.environment import OVERRIDE_SOURCE, RefName, resolve_environment
from iltero.config.load import CONFIG_DIR, CONFIG_FILE, LoadedConfig, enclosing_repository
from iltero.core.ci import detect_provider, is_ci
from iltero.core.exceptions import IntegrityError, SourceNotIdentifiedError, UsageError
from iltero.core.git import current_branch, folder_tree, head_commit, origin_repository

# A directory relative to the repository's root, as a record names it.
_DIRECTORY_PATH: Final[TypeAdapter[str]] = TypeAdapter(DirectoryPath)
# The executor provider for a CI system the CLI cannot name.
UNNAMED_CI_PROVIDER: Final = "ci"


@dataclass(frozen=True)
class Placement:
    """Where a project sits: the root of the git repository that holds it, and its folder relative to that root."""

    repository: Path
    # "." when the project is the repository's root.
    project_directory: str


def placement_of(project: Path) -> Placement:
    """The repository that holds the ``project`` folder, and where the folder sits in it.

    A repository may hold several projects, one for each stack, each in its own folder. A project inside another
    project's folder is refused, so each folder's code belongs to one project only.
    """
    folder = project.resolve(strict=False)
    root = enclosing_repository(folder)
    if root is None:
        raise SourceNotIdentifiedError(
            f"{project} is not in a git repository, so the CLI cannot name the commit of the checked files. Put the "
            "project folder in a git repository with at least one commit. The project folder is the one that holds "
            ".iltero/config.yml, or the current folder."
        )
    for parent in folder.parents:
        if not parent.is_relative_to(root):
            break
        if (parent / CONFIG_DIR / CONFIG_FILE).is_file():
            raise UsageError(
                f"{project} is inside the project at {parent}. A project cannot hold another one, so give each "
                "project its own folder."
            )
    relative = folder.relative_to(root).as_posix()
    try:
        return Placement(root, _DIRECTORY_PATH.validate_python(relative))
    except ValidationError:
        raise UsageError(
            f"A record cannot name the project folder {relative} by its path in the repository. Rename the folder."
        ) from None


def check_same_project(car: CAR, project: Path) -> None:
    """Refuse to add a stage to a record of another project folder than ``project``, the one this stage runs in.

    A repository may hold several projects, and a later stage must continue the record of its own.
    """
    here = placement_of(project).project_directory
    if car.subject.project_directory != here:
        raise IntegrityError(
            f"The record is of the project in {car.subject.project_directory}, but this stage runs in the project in "
            f"{here}. Run the stage in the record's project, or pass the --out of the project in {here}."
        )


def project_tree_of(placement: Placement, commit: str, *, scratch: Path) -> dict[str, str]:
    """The git tree of the project folder in ``commit``, the commit the record names, as the record names it.

    Two commits with the same tree hold the same project files, even when other folders of the repository changed.
    The folder must be in the commit, so a reader can find it there. A folder git does not hold, one written in another
    letter case than git's, or a submodule's folder, is refused.
    """
    tree = folder_tree(placement.repository, commit, placement.project_directory, scratch=scratch)
    if tree is None:
        raise SourceNotIdentifiedError(
            f"The commit does not hold the project folder {placement.project_directory} as a folder. Commit the "
            "project, then check again."
        )
    return {"id": tree}


def source_of(placement: Placement, *, scratch: Path) -> Source:
    """The commit and branch the evaluated tree is at, the repository it comes from, and its pull request.

    A CI system names the repository and the pull request. Without one, the repository is the one the tree was
    cloned from, and the run is never a pull request. A null in the source means the fact has no value, so each
    part is null only when the CLI knows there is none.
    """
    repo = placement.repository
    commit = head_commit(repo, scratch=scratch)
    branch = current_branch(repo, scratch=scratch)
    ref = None if branch.name is None else {"type": "branch", "name": branch.name}
    provider = detect_provider(os.environ)
    repository = provider.repository(os.environ) if provider is not None else None
    if repository is None:
        repository = origin_repository(repo, scratch=scratch)
    pull_request = provider.pull_request(os.environ) if provider is not None else None
    source = {
        "vcs": "git",
        "commit": {"sha": commit},
        "repository": None if repository is None else {"name": repository},
        "ref": ref,
        "pull_request": None if pull_request is None else {"id": pull_request},
    }
    try:
        return Source.model_validate(source)
    except ValidationError:
        raise SourceNotIdentifiedError(
            "The record format does not accept the name of this run's repository or pull request."
        ) from None


def environment_of(override: str | None, source: Source, config: LoadedConfig | None) -> str:
    """The environment named on the command line, or the one the project's rules give the branch.

    A project that declares its environments accepts only one of them on the command line, so a misspelt name is
    refused rather than recorded.
    """
    if override is not None:
        declared = list(config.config.environments) if config is not None else []
        if declared and override not in declared:
            raise UsageError(
                f"--environment {override}: The project's configuration declares no such environment. "
                f"It declares: {', '.join(declared)}."
            )
        return override
    if config is not None and source.ref is not None:
        ref = RefName(source.ref.name, "branch", OVERRIDE_SOURCE)
        match = resolve_environment(config.config.environments, ref, remedy="Name one with --environment.")
        if match is not None:
            return match.name
    raise SourceNotIdentifiedError(
        "The CLI cannot tell the environment. Pass --environment, or add a rule for the current branch under "
        "`environments` in the project's configuration."
    )


def executor_of() -> Executor:
    """Who is running: a workload when a CI provider says so, otherwise a person on a machine."""
    provider = detect_provider(os.environ)
    if provider is not None:
        # A CI provider's name is a plain string in ``core``. The contract checks it is one it names.
        workload = {"type": "workload", "provider": provider.name, "ci_run_id": provider.run_id(os.environ)}
        try:
            return Executor.model_validate(workload)
        except ValidationError:
            raise SourceNotIdentifiedError(
                f"The CLI names this CI system {provider.name!r}, which the record format does not accept. "
                "This is a fault in the CLI, so report it."
            ) from None
    if is_ci():
        return Executor(type="workload", provider=UNNAMED_CI_PROVIDER, ci_run_id=None)
    return Executor(type="human", provider="local", ci_run_id=None)


def scope_of(environment: str, served: ServedEnvironment | None) -> OrganizationScope:
    """The scope every evaluation input carries: the environment the change is for, whether it is production, and the
    pipeline definitions it allows.

    Only the server that opened the run says these two things. Without one, ``served`` is ``None``, and the input holds
    the unknown marker for both. A check that reads one then comes out ``unknown``, so a run without the server never
    skips a production check.
    """
    unknown = NOT_SUPPLIED.model_dump(mode="json", by_alias=True)
    if served is None:
        return OrganizationScope.model_validate(
            {"environment": {"name": environment, "production": unknown, "allowed_pipeline_definitions": unknown}}
        )
    allowed = [entry.model_dump(mode="json") for entry in served.allowed_pipeline_definitions]
    return OrganizationScope.model_validate(
        {
            "environment": {
                "name": environment,
                "production": served.production,
                "allowed_pipeline_definitions": allowed,
            }
        }
    )
