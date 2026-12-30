"""Shared test fixtures."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import typer.rich_utils
from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID, SHIPPED_DOCUMENTS
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.assertion_id import ILTERO_ID_PREFIX
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.events_file import events_file_bytes
from iltero_schemas.models.common.record_coverage import combine_in_order
from iltero_schemas.models.common.stage_counts import evaluator_status_counts
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.iac.run.plan_scanners import RequirementSources
from iltero.assurance.iac.tool import IacTool
from iltero.assurance.iac.tools import IAC_TOOLS
from iltero.core.ci.registry import _CI_INDICATORS as CI_INDICATORS
from iltero.core.logging import reset_for_tests

# The project file a local stage read its scanner requirements from.
PROJECT_FILE = {"path": ".iltero/config.yml", "digest": "sha256:" + "ab" * 32}
# A local stage that read no project file and was given no scanner on the command line.
NO_PROJECT_FILE_SOURCES = RequirementSources(served=False, command_line=frozenset(), declared_in=None)
# A local stage whose groups of scanners all came from the project file.
PROJECT_FILE_SOURCES = RequirementSources(served=False, command_line=frozenset(), declared_in=PROJECT_FILE)

# Every assertion file the installed contract package ships, in file name order.
STARTER_FILES = [Path(str(document)) for document in SHIPPED_DOCUMENTS.values()]


def shipped_file(file_name: str) -> Path:
    """The shipped assertion file called ``file_name``, such as ``ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml``."""
    return Path(str(SHIPPED_DOCUMENTS[file_name.removesuffix(".yaml")]))


# The shipped starters an infrastructure change can evaluate: the ones about an image are left out, so a record written
# from these lists no assertion outside its activity.
IAC_STARTER_FILES = sorted(path for path in STARTER_FILES if not path.name.startswith("ILT.IMAGE."))
# The shipped check of storage encryption, which only a scanner decides, and a project's copy of it that reads the plan
# itself, which the contract keeps as a vector.
SHIPPED_STORAGE_ENCRYPTED = "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"
CONDITION_STORAGE_ENCRYPTED = Path(str(VECTORS)) / "assertions" / "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED.yaml"
# The prefix a test project gives its own copies of the starter assertions. ``ILT.`` is reserved for the shipped ones.
PROJECT_PREFIX = "ACME."


def own(starter_id: str) -> str:
    """The id a test project gives its copy of the starter ``starter_id``.

    The built-in binding check keeps its id: a project may hold an unchanged copy of it.
    """
    return (
        starter_id
        if starter_id == APPLIED_PLAN_MATCHES_ID
        else PROJECT_PREFIX + starter_id.removeprefix(ILTERO_ID_PREFIX)
    )


def own_copy(starter_id: str) -> bytes:
    """The starter ``starter_id`` as a project's own file: the same rule under the project's id.

    The copy of the storage encryption check is the one that reads the plan itself, because a scanner alone decides
    the shipped one.
    """
    if starter_id == SHIPPED_STORAGE_ENCRYPTED:
        return CONDITION_STORAGE_ENCRYPTED.read_bytes()
    text = shipped_file(f"{starter_id}.yaml").read_text(encoding="utf-8")
    line = f"id: {starter_id}\n"
    assert line in text, f"{starter_id}: the shipped file does not name its id the way this copy expects"
    return text.replace(line, f"id: {own(starter_id)}\n", 1).encode("utf-8")


# Real captured tool output; every file is listed in tests/fixtures/MANIFEST.json.
FIXTURES = Path(__file__).resolve().parent / "fixtures"
TERRAFORM_FIXTURES = FIXTURES / "iac" / "terraform"
IMAGE_FIXTURES = FIXTURES / "image" / "build"
KUBERNETES_FIXTURES = FIXTURES / "image" / "deploy" / "kubernetes"
# The IaC tool that wrote every Terraform fixture.
TERRAFORM: IacTool = IAC_TOOLS["terraform"]


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "real_fsync: keep the operating system's real file sync for this test")


@pytest.fixture(autouse=True)
def _no_file_sync(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip the operating system's file sync in tests, because it is slow on a CI runner and proves nothing here.

    The CLI syncs a file (and its folder) only through ``os.fsync``. A test that checks syncing carries the
    ``real_fsync`` marker and gets the real function. It may also replace the function with its own.
    """
    if request.node.get_closest_marker("real_fsync") is None:
        monkeypatch.setattr(os, "fsync", lambda fd: None)


# The CLI version the contract's sample records name as their writer, and the modules that write it into a record.
SAMPLES_CLI_VERSION = "0.1.0"
_VERSION_WRITERS = (
    "iltero.assurance.artifacts.writer",
    "iltero.assurance.iac.identity_extract",
    "iltero.assurance.iac.run.collect",
    "iltero.assurance.iac.run.notes",
    "iltero.assurance.run.stage",
)


@pytest.fixture
def written_as_the_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    """Write records as the CLI version the contract's samples name, so the two can be compared byte for byte."""
    for module in _VERSION_WRITERS:
        monkeypatch.setattr(f"{module}.__version__", SAMPLES_CLI_VERSION)


@pytest.fixture(autouse=True)
def _plain_help_text(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep help and usage text plain, as it is outside CI.

    Typer colours its output when ``GITHUB_ACTIONS`` is set. The colour codes
    split an option name like ``--unit``, so a test looking for it fails in CI.
    """
    monkeypatch.setattr(typer.rich_utils, "FORCE_TERMINAL", False)


@pytest.fixture(autouse=True)
def _reset_iltero_logging() -> Iterator[None]:
    """Restore clean logger state between tests.

    ``configure_logging`` mutates module-global state (handlers, levels,
    ``propagate=False`` on the ``iltero`` logger, a root-logger filter). If
    one test enables it and a later test depends on caplog's root-propagation
    capture, records would silently disappear.
    """
    reset_for_tests()
    yield
    reset_for_tests()


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No test reads or writes the user's real profile.

    ``Path.home()``, ``HOME`` and ``USERPROFILE`` point at a private directory
    under ``tmp_path``. ``LOCALAPPDATA`` is ``tmp_path`` itself, because on
    Windows a scratch directory must lie under it, and tests put theirs in
    ``tmp_path``.
    """
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    for name in ("ILTERO_SCRATCH_DIR", "ILTERO_OPA_PATH", "ILTERO_SIGNING_KEYS_FILE"):
        monkeypatch.delenv(name, raising=False)
    return home


# The variables of the CI job that runs the suite. A test about a CI job sets its own.
_CI_JOB_PREFIXES = ("GITHUB_", "ACTIONS_", "RUNNER_")


@pytest.fixture(autouse=True)
def _outside_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run every test as on a developer's machine, even when the suite runs in CI.

    Otherwise a test would read the job's own pull request, repository and identity.
    """
    for name in [name for name in os.environ if name.startswith(_CI_JOB_PREFIXES) or name in CI_INDICATORS]:
        monkeypatch.delenv(name)


def github_event(directory: Path, monkeypatch: pytest.MonkeyPatch, event: dict[str, Any]) -> None:
    """Write the event that started a GitHub Actions job, as GitHub does, and point the job's variable at it."""
    path = directory / "github-event.json"
    path.write_text(json.dumps(event), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))


@pytest.fixture
def scratch(tmp_path: Path) -> Path:
    """A private scratch directory standing in for the run's state."""
    d = tmp_path / "scratch"
    d.mkdir(0o700)
    return d


# A project's configuration with one environment rule, as the tests write it.
PROJECT_CONFIG = """\
version: 1
iac_tool: terraform
assertions:
  paths: [./assertions]
  include_starter_assertions: false
  custom_policies: []
  scanner_check_mapping: null
  iac_scanner_requirements: []
  image_scanner_requirements: []
  local_exceptions: null
  values_known_after_deployment: postpone
redaction:
  additional_paths: []
  exempt_paths: []
environments:
  production: {git_ref: {type: branch, name: main}}
stages: {out_of_scope: []}
"""


# The stack a linked test project belongs to: the one every served run in the tests is pinned to.
LINKED_STACK_ID = "5d2c8a10-3f4b-4e6a-8c7d-9b0e1f2a3c4d"
# The section that links a test project to a server.
PLATFORM_SECTION = (
    "platform:\n"
    "  api_url: https://api.example.test/v1\n"
    "  organization_id: 0f6e4c3a-1b2c-4d5e-8f90-abcdef123456\n"
    f"  stack_id: {LINKED_STACK_ID}\n"
)

# The remote a linked project was cloned from. Its path is the repository the sample records of tracked runs name.
LINKED_REMOTE = "https://git.example.test/example/payments.git"


# Committed repositories, built once per test worker for each distinct content. Each test gets its own copy.
_TEMPLATES: dict[tuple[str, tuple[str, ...], str], Path] = {}
_template_folder: Path | None = None


@pytest.fixture(scope="session", autouse=True)
def _git_template_folder(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """The folder that holds the committed repositories ``git_project`` copies, for the whole run."""
    global _template_folder
    _template_folder = tmp_path_factory.mktemp("git-templates")
    yield
    _template_folder = None
    _TEMPLATES.clear()


def _committed_template(config: str, assertion_ids: tuple[str, ...], folder: str) -> Path:
    """The repository that ``git_project`` copies, built with git the first time its content is asked for."""
    key = (config, assertion_ids, folder)
    if key in _TEMPLATES:
        return _TEMPLATES[key]
    assert _template_folder is not None, "git_project needs the session's template folder"
    # A new folder for every attempt, so an attempt that failed halfway never blocks the next one.
    template = Path(tempfile.mkdtemp(dir=_template_folder))
    project = template / folder
    (project / ".iltero").mkdir(parents=True)
    # Bytes, not text: the project file's digest must not depend on the platform's line ending.
    (project / ".iltero" / "config.yml").write_bytes(config.encode("utf-8"))
    (project / "assertions").mkdir()
    for assertion_id in assertion_ids:
        (project / "assertions" / f"{own(assertion_id)}.yaml").write_bytes(own_copy(assertion_id))
    home = Path(tempfile.mkdtemp(dir=_template_folder))
    # No git variable of the running test may reach a template that every later test copies.
    env = {
        **{name: value for name, value in os.environ.items() if not name.startswith("GIT_")},
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "XDG_CONFIG_HOME": str(home),
        # Newer git runs background maintenance after a commit. It makes and removes lock files in ``.git`` while a
        # test copies the template, and the copy fails. Every git command here has it switched off.
        "GIT_CONFIG_COUNT": "3",
        "GIT_CONFIG_KEY_0": "maintenance.auto",
        "GIT_CONFIG_VALUE_0": "false",
        "GIT_CONFIG_KEY_1": "gc.auto",
        "GIT_CONFIG_VALUE_1": "0",
        "GIT_CONFIG_KEY_2": "maintenance.autoDetach",
        "GIT_CONFIG_VALUE_2": "false",
    }
    # A linked project's runs are ones the server opens, and their records name the repository the tree was cloned
    # from. A project that is not linked has no remote, as a sample record of a local run names no repository.
    remote = [["remote", "add", "origin", LINKED_REMOTE]] if PLATFORM_SECTION in config else []
    for args in (
        ["init", "-q", "-b", "main"],
        # Kept in the repository's own configuration, so the copies that tests make never start maintenance either.
        ["config", "maintenance.auto", "false"],
        ["config", "gc.auto", "0"],
        *remote,
        ["add", "-A"],
        ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "one"],
    ):
        subprocess.run(["git", *args], cwd=template, env=env, capture_output=True, check=True)
    _TEMPLATES[key] = template
    return template


def git_project(
    root: Path, *assertion_ids: str, linked: bool = False, blocks_late_values: bool = False, folder: str = "."
) -> Path:
    """A committed git repository at ``root``, with a project in its ``folder``, the configuration above and the
    project's own copies of the named starters. Returns the project's folder.

    ``linked`` adds the section that links it to a server, which every tracked run and pre-deploy stage needs.
    ``blocks_late_values`` makes the plan gate stop on a check of a value known only after the deployment, rather
    than postpone it.
    """
    repository, root = root, root / folder
    config = PROJECT_CONFIG + (PLATFORM_SECTION if linked else "")
    if blocks_late_values:
        config = config.replace("values_known_after_deployment: postpone", "values_known_after_deployment: block")
    template = _committed_template(config, assertion_ids, folder)
    shutil.copytree(template, repository, symlinks=True)
    return root


def rewrite_record(unit: Path, edit: Callable[[dict[str, Any]], None]) -> None:
    """Edit a unit's record and repair every digest that binds it, so only re-running it can tell.

    A record is bound to its events file and to that file's entry in the
    evidence register; a test that changes what the record says has to keep
    those true, or verification stops before the thing under test.
    """
    car_file = unit / "car.json"
    car = json.loads(car_file.read_bytes())
    edit(car)
    # A forger keeps the plan stage's verdict its counts' and the top level its stages combined.
    stage = car["stages"]["plan"]
    # The record has only its plan stage, so each evaluator's counts are the plan stage's, and the record's.
    by_evaluator = evaluator_status_counts([AssuranceEvent.model_validate(event) for event in car["events"]])
    stage["coverage"]["evaluator_status_counts"] = car["coverage"]["evaluator_status_counts"] = by_evaluator
    outcome = stage_outcome(Coverage.model_validate(stage["coverage"]))
    stage.update(outcome.model_dump(mode="json"))
    car.update(combine_in_order(car["expected_stages"], {"plan": outcome}).model_dump(mode="json"))
    events = events_file_bytes([AssuranceEvent.model_validate(event) for event in car["events"]])
    (unit / "plan" / "events.json").write_bytes(events)
    car["stages"]["plan"]["events"]["digest"] = digest(events)
    for ref in car["evidence_refs"]:
        if ref["ref_id"] == "plan/events.json":
            ref["digest"], ref["size_bytes"] = digest(events), len(events)
    car_file.write_bytes(canonical_bytes(car))
