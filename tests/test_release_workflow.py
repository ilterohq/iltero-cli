"""The release workflow accepts only the tag of the project's version, and marks a release candidate as one.

The tests run the workflow's own steps, with stand-ins for the programs that reach the network.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
TAG_STEP = "The tag names the project version and sits on main"
CONTRACT_STEP = "The shared contract is one exact published version"
CHANGELOG_STEP = "The changelog has this version's section and nothing left unreleased"
RELEASE_STEP = "Create the release with every distribution and the SBOM attached"

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the workflow's steps run on Linux only")


def _run(folder: Path, job: str, name: str, tag: str, *, on_main: bool = True) -> subprocess.CompletedProcess[str]:
    """Run one step of the workflow in ``folder``. The stand-ins for git and gh print their arguments.

    Git's answer to whether the commit is on main is ``on_main``.
    """
    jobs: dict[str, Any] = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    [step] = [each for each in jobs[job]["steps"] if each.get("name") == name]
    refusal = "" if on_main else '[ "$1" != merge-base ]\n'
    programs = folder / "programs"
    programs.mkdir()
    for program in ("git", "gh"):
        (programs / program).write_text(f'#!/bin/sh\necho {program} "$@"\n{refusal}', encoding="utf-8")
        (programs / program).chmod(0o755)
    environment = {
        "PATH": f"{programs}{os.pathsep}{os.environ['PATH']}",
        "TAG": tag,
        "GITHUB_SHA": "a-commit",
        "GITHUB_REPOSITORY": "an/example",
        "RUNNER_TEMP": str(folder),
    }
    command = ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]]
    return subprocess.run(command, cwd=folder, env=environment, capture_output=True, text=True, check=False)


def _project(folder: Path, version: str, contract: str = "0.2.0") -> None:
    text = f'version = "{version}"\ndependencies = [\n    "iltero-schemas=={contract}",\n]\n'
    (folder / "pyproject.toml").write_text(text, encoding="utf-8")
    (folder / "pdm.lock").write_text("", encoding="utf-8")


@pytest.mark.parametrize(
    ("version", "tag"), [("0.9.0", "v0.9.0"), ("0.9.0rc1", "v0.9.0rc1"), ("1.10.0rc12", "v1.10.0rc12")]
)
def test_the_tag_of_the_project_version_is_accepted(tmp_path: Path, version: str, tag: str) -> None:
    _project(tmp_path, version)
    assert _run(tmp_path, "verify", TAG_STEP, tag).returncode == 0


@pytest.mark.parametrize(
    ("version", "tag"),
    [
        ("0.9.0", "v0.9.1"),
        ("0.9.0", "v0.9.0rc1"),
        ("0.9.0rc1", "v0.9.0"),
        ("0.9.0rc1", "v0.9.0-rc.1"),
        ("0.9.0rc1", "v0.9.0rc2"),
        ("0.9.0-rc.1", "v0.9.0-rc.1"),
        ("0.9.0rc0", "v0.9.0rc0"),
        ("0.9.0rc01", "v0.9.0rc01"),
        ("0.9.0b1", "v0.9.0b1"),
    ],
)
def test_any_other_tag_is_refused(tmp_path: Path, version: str, tag: str) -> None:
    _project(tmp_path, version)
    done = _run(tmp_path, "verify", TAG_STEP, tag)
    assert done.returncode == 1
    assert f"tag {tag} does not match project version {version}" in done.stdout


def test_a_commit_that_is_not_on_main_is_refused(tmp_path: Path) -> None:
    _project(tmp_path, "0.9.0rc1")
    assert _run(tmp_path, "verify", TAG_STEP, "v0.9.0rc1", on_main=False).returncode == 1


@pytest.mark.parametrize(
    ("tag", "contract", "code"),
    [("v0.9.0rc1", "0.2.0rc1", 0), ("v0.9.0rc1", "0.2.0", 0), ("v0.9.0", "0.2.0", 0), ("v0.9.0", "0.2.0rc1", 1)],
)
def test_only_a_candidate_may_depend_on_a_candidate_of_the_contract(
    tmp_path: Path, tag: str, contract: str, code: int
) -> None:
    _project(tmp_path, "0.9.0", contract)
    assert _run(tmp_path, "verify", CONTRACT_STEP, tag).returncode == code


@pytest.mark.parametrize(("tag", "marked"), [("v0.9.0rc1", True), ("v0.9.0", False)])
def test_only_a_candidate_is_published_as_a_prerelease(tmp_path: Path, tag: str, marked: bool) -> None:
    done = _run(tmp_path, "github-release", RELEASE_STEP, tag)
    assert done.returncode == 0
    assert done.stdout.startswith(f"gh release create {tag} ")
    assert ("--prerelease" in done.stdout.split()) is marked


@pytest.mark.parametrize(("tag", "code"), [("v0.9.0rc1", 0), ("v0.9.0", 1)])
def test_the_changelog_needs_a_section_for_the_tag(tmp_path: Path, tag: str, code: int) -> None:
    text = "# Changelog\n\n## [Unreleased]\n\n## [0.9.0rc1]\n\nA candidate.\n\n## [0.8.0]\n\nFirst.\n"
    (tmp_path / "CHANGELOG.md").write_text(text, encoding="utf-8")
    assert _run(tmp_path, "verify", CHANGELOG_STEP, tag).returncode == code
