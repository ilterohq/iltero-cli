"""Every command except ``run close`` and ``storage fetch`` runs with no network, no credential and no keyring.

``iac check`` and ``image check`` reach the server only in a CI job of a project linked to one. Each is proven
offline here in a project that is not linked, and with ``--local`` in one that is.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest
import typer
from iltero_schemas.canonical import digest
from iltero_schemas.vectors.paths import VECTORS
from typer.testing import CliRunner

from iltero.cli import app
from iltero.core.exceptions import IlteroError
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project, github_event
from tests.image_scans import GIVEN as SCAN_REPORTS
from tests.image_scans import OSRELEASE
from tests.signing_keys_helper import trust_keys
from tests.unit.assurance.car.audit_package.packages import (
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    verify_argv,
)
from tests.unit.commands.image.test_image_admission import ADMITTED, CASES, case_argv
from tests.unit.commands.image.test_image_check import BUILD, STARTERS

runner = CliRunner()
FIXTURES = Path(__file__).resolve().parent / "fixtures"
PLAN = FIXTURES / "iac" / "terraform" / "plan-create.json"
REGO = FIXTURES / "rego" / "acme"
CHECKOV = FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json"
APPLY = FIXTURES / "iac" / "terraform" / "apply"
STATE = APPLY / "change.state.json"
REMOTE_BACKEND = FIXTURES / "iac" / "terraform" / "backend" / "http"
IMAGE = FIXTURES / "image" / "build"
# A build's image, by the digest of the index its captured metadata names.
IMAGE_REFERENCE = (
    "127.0.0.1:5000/acme/api:1.4.2@sha256:6478fc1f518b0440598919a02f9f9aa093ea340511f1326095f70b904d030f8d"
)
# An image another party built, by the digest of its one manifest.
SCANNED_IMAGE = f"127.0.0.1:5000/acme/vendor-image@{digest(OSRELEASE)}"
# A StatefulSet a cluster ran, and the image it was deployed with.
WORKLOAD = FIXTURES / "image" / "deploy" / "kubernetes" / "stateful-set-rolled-out"
DEPLOYED_IMAGE = "docker.io/library/nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"
POST_DEPLOY = [
    "iac",
    "check",
    "--stage",
    "post_deploy",
    "--plan",
    str(APPLY / "change.plan.json"),
    "--apply-log",
    str(APPLY / "change.apply.ndjson"),
    "--state",
    str(STATE),
    "--out",
    "{out}",
]
# The contract's sample audit package.
AUDIT_PACKAGE = Path(str(VECTORS)) / "audit_package_archives" / "a_package_with_its_files.tar.gz"
# The organization the contract's sample run lists are of, and the sample run list.
ORGANIZATION = "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46"
RUN_LIST = Path(str(VECTORS)) / "run_lists" / "2026-10.json"
# Where a record is written: outside the working tree, and set per test by the ``repo`` fixture.
_OUT = "{out}"

# Every offline command with the invocations that exercise its paths, and the
# commands that may open a connection. A command registered on the app must
# appear in exactly one of the two.
OFFLINE: dict[str, list[list[str]]] = {
    "--version": [["--version"]],
    "assertions validate": [
        ["assertions", "validate", "assertions"],
        ["assertions", "validate", "assertions", "--format", "json"],
        ["assertions", "validate", "--help"],
    ],
    "assertions digest": [["assertions", "digest", "assertions", "--format", "json"]],
    "assertions compile": [
        ["assertions", "compile", "assertions", "--out", "out"],
        ["assertions", "compile", "assertions", "--out", "out-json", "--format", "json"],
    ],
    "doctor": [["doctor"], ["doctor", "--format", "json"], ["doctor", "--help"]],
    "evaluator pin": [
        ["evaluator", "pin", "--platform", "linux-x86_64"],
        ["evaluator", "pin", "--platform", "linux-x86_64", "--format", "json"],
        ["evaluator", "pin", "--help"],
    ],
    "environment detect": [
        ["environment", "detect", "--current-git-ref", "refs/heads/main"],
        ["environment", "detect", "--current-git-ref", "refs/tags/v1", "--format", "json"],
        ["environment", "detect", "--help"],
    ],
    "iac check": [
        ["iac", "check", "--stage", "plan", "--plan", str(PLAN), "--out", _OUT],
        ["iac", "check", "--stage", "plan", "--plan", str(PLAN), "--out", _OUT, "--custom-policy", str(REGO)],
        # The record here was written now, after the fixture's apply, so post-deploy refuses it (5).
        POST_DEPLOY,
        # A unit with no record: the apply is bound to no checked plan (8).
        [*POST_DEPLOY, "--unit", "unrecorded"],
        # The same, when the pipeline says the state after the apply could not be read (8).
        [*POST_DEPLOY[: POST_DEPLOY.index("--state")], "--state-unreadable", "--out", _OUT, "--unit", "unrecorded"],
        ["iac", "check", "--help"],
    ],
    "image check": [
        [
            "image",
            "check",
            "--stage",
            "plan",
            "--image",
            IMAGE_REFERENCE,
            "--build-metadata",
            str(IMAGE / "buildx-metadata-index.json"),
            "--image-index",
            str(IMAGE / "image-index.json"),
            # An image build is a run of its own, so it is written apart from the IaC checks above.
            "--out",
            f"{_OUT}-image",
        ],
        # A deployment of an image is a run of its own too; its later stages are run in order below.
        ["image", "check", "--stage", "pre_deploy", "--image", DEPLOYED_IMAGE, "--out", f"{_OUT}-deploy"],
        ["image", "check", "--help"],
    ],
    "image scan": [
        # An image another party built, pushed as one manifest, with Grype's scan of it.
        [
            "image",
            "scan",
            "--image",
            SCANNED_IMAGE,
            "--scanner",
            "grype",
            "--scanner-report",
            str(SCAN_REPORTS / "osrelease_only_grype.json"),
            "--out",
            f"{_OUT}-scan",
        ],
        ["image", "scan", "--help"],
    ],
    "evidence collect": [
        ["evidence", "collect", "checkov", str(CHECKOV), "--plan", str(PLAN), "--out", f"{_OUT}-evidence"],
        ["evidence", "collect", "--help"],
    ],
    "identity extract": [
        ["identity", "extract", "--state", str(STATE), "--out", _OUT, "--unit", "extracted"],
        ["identity", "extract", "--help"],
    ],
    "config show": [["config", "show"], ["config", "show", "--format", "json"], ["config", "show", "--help"]],
    "state check": [["state", "check", "--working-directory", str(REMOTE_BACKEND)], ["state", "check", "--help"]],
    "units list": [["units", "list"], ["units", "list", "--format", "json"], ["units", "list", "--help"]],
    # ``--project-dir`` points at a fresh directory: the project this runs in already has a configuration.
    "init": [
        [
            "init",
            "--assertions",
            "assertions",
            "--environment",
            "production",
            "--git-ref",
            "branch:main",
            "--project-dir",
            _OUT,
        ],
        ["init", "--help"],
    ],
    "record build": [["record", "build", "--out", _OUT, "--allow-missing-stages"], ["record", "build", "--help"]],
    "record verify": [
        ["record", "verify", _OUT + "/units/root"],
        ["record", "verify", _OUT + "/units/root", "--format", "json"],
        ["record", "verify", "--help"],
    ],
    "record report": [
        ["record", "report", _OUT + "/units/root"],
        ["record", "report", _OUT + "/units/root", "--format", "html", "--out", _OUT + "/report"],
        ["record", "report", _OUT + "/units/root", "--format", "sarif"],
        ["record", "report", _OUT + "/units/root", "--summary"],
        ["record", "report", "--help"],
    ],
    "record scope": [
        ["record", "scope", _OUT + "/units/root", "--stage", "pre_deploy"],
        ["record", "scope", _OUT + "/units/root", "--stage", "plan", "--format", "json"],
        ["record", "scope", "--help"],
    ],
    # The sample package is signed by a development key, which the file given does not list: it is refused (9).
    "audit package": [
        ["audit", "package", str(AUDIT_PACKAGE)],
        ["audit", "package", str(AUDIT_PACKAGE), "--format", "json"],
        ["audit", "package", str(AUDIT_PACKAGE), "--cited-files", str(AUDIT_PACKAGE.parent)],
        ["audit", "package", str(AUDIT_PACKAGE), "--out", f"{_OUT}-audit"],
        ["audit", "package", "--help"],
    ],
    # The sample run list is signed by a development key too, so it is refused (9).
    "audit runs": [
        ["audit", "runs", str(RUN_LIST), "--organization", ORGANIZATION],
        ["audit", "runs", str(RUN_LIST), "--organization", ORGANIZATION, "--format", "json"],
        ["audit", "runs", "--help"],
    ],
    # The full decision runs offline in ``test_an_image_admission_check_runs_without_network`` below.
    "image admission check": [["image", "admission", "check", "--help"]],
    "record replay": [
        ["record", "replay", _OUT + "/units/root"],
        ["record", "replay", _OUT + "/units/root", "--format", "json"],
        ["record", "replay", "--help"],
    ],
}
# Commands that use the network: four talk to the server, one downloads the pinned scanners, and one reads the
# organization's own storage.
NETWORK: frozenset[str] = frozenset(
    {"run close", "iac runtime check", "scanners install", "image statement", "storage fetch", "keys fetch"}
)
CREDENTIALS = ("ILTERO_TOKEN", "ILTERO_ID_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
# What an offline command may exit with here: a verdict over the sample plan (0, 1, 3), a gap when no
# evaluator is available on this checkout (6), the evaluator's own problem (4).
ALLOWED_CODES = (0, 1, 3, 4, 6)
# A command that needs the pinned evaluator refuses without one. Whether this machine has the
# binary decides which of the two happens; neither reaches the network, which is what is tested here.
NEEDS_EVALUATOR_CODES = (*ALLOWED_CODES, 2)
# What the audit package command exits with here. Its sample is signed by a development key that the keys Iltero
# ships do not list, so the statement does not hold (9). Its help exits 0.
AUDIT_PACKAGE_CODE = 9
# What the audit runs command exits with here: its sample run list is signed by a development key, so it is refused.
AUDIT_RUNS_CODE = 9
# Post-deploy refuses these files here. The record for ``root`` was written now, after the fixture's
# apply started (5). The other unit has no record at all (8).
POST_DEPLOY_CODES = {"root": 5, "unrecorded": 8}


@pytest.fixture
def connection_attempts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record every attempt to open a connection; the command under test must make none."""
    attempts: list[str] = []

    def refuse(*args: object, **kwargs: object) -> None:
        attempts.append(repr(args))
        raise AssertionError("an offline command opened a socket")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    return attempts


def test_an_audit_package_checked_with_out_writes_its_two_files_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], connection_attempts: list[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    archive = signed_package(tmp_path).archive
    code, _, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, archive, "--out", str(tmp_path / "written")))
    (day,) = (tmp_path / "written").iterdir()
    assert code == ExitCode.COVERAGE_GAP
    assert sorted(path.name for path in day.iterdir()) == ["period-report.json", "population.csv"]
    assert connection_attempts == []


@pytest.fixture(autouse=True)
def _no_credentials_or_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in CREDENTIALS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setitem(sys.modules, "keyring", None)  # importing keyring would fail loudly


@pytest.fixture
def out_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
    monkeypatch.chdir(project)
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
    out = tmp_path / "out"
    # A record to work on: the commands that read one are offline too, and have nothing to read otherwise.
    result = runner.invoke(app, ["iac", "check", "--stage", "plan", "--plan", str(PLAN), "--out", str(out)])
    assert result.exit_code in ALLOWED_CODES, result.output
    return out


@pytest.mark.parametrize("argv", [argv for argvs in OFFLINE.values() for argv in argvs], ids=" ".join)
def test_command_runs_without_network_credentials_or_keyring(
    argv: list[str], out_dir: Path, connection_attempts: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    if argv[0] == "audit":
        # A signing keys file that does not list the keys that signed the samples.
        trust_keys(monkeypatch, {})
    result = runner.invoke(app, [part.replace(_OUT, str(out_dir)) for part in argv])
    assert connection_attempts == []
    # Reading a policy and replaying a record both need the pinned evaluator and refuse without one;
    # every other command must not raise. Neither refusal reaches the network to find that out.
    refusable = argv[:2] == ["record", "replay"] or "--custom-policy" in argv
    post_deploy = "post_deploy" in argv and "--help" not in argv
    allowed: tuple[type[BaseException], ...] = (SystemExit, IlteroError) if refusable or post_deploy else (SystemExit,)
    assert result.exception is None or isinstance(result.exception, allowed), result.output
    code = result.exception.code if isinstance(result.exception, IlteroError) else result.exit_code
    if post_deploy:
        unit = argv[argv.index("--unit") + 1] if "--unit" in argv else "root"
        assert code == POST_DEPLOY_CODES[unit], result.output
        return
    if argv[:2] == ["audit", "package"]:
        assert code == (0 if "--help" in argv else AUDIT_PACKAGE_CODE), result.output
        return
    if argv[:2] == ["audit", "runs"]:
        assert code == (0 if "--help" in argv else AUDIT_RUNS_CODE), result.output
        return
    assert code in (NEEDS_EVALUATOR_CODES if refusable else ALLOWED_CODES), result.output


def test_an_image_deployment_s_three_stages_run_without_network(out_dir: Path, connection_attempts: list[str]) -> None:
    out = str(out_dir / "deploy")
    reading = [
        "--cluster-id",
        "74f9f5a4-ed3f-45e5-9863-f25648606762",
        "--workload-before-pods-listing",
        str(WORKLOAD / "workload-before-pods-listing.json"),
        "--workload-after-pods-listing",
        str(WORKLOAD / "workload-after-pods-listing.json"),
        "--pods",
        str(WORKLOAD / "pods.json"),
    ]
    for stage, options in (
        ("pre_deploy", ["--image", DEPLOYED_IMAGE]),
        ("post_deploy", ["--image", DEPLOYED_IMAGE]),
        ("post_verify", reading),
    ):
        result = runner.invoke(app, ["image", "check", "--stage", stage, *options, "--out", out])
        assert result.exception is None or isinstance(result.exception, SystemExit), result.output
        assert result.exit_code in ALLOWED_CODES, result.output
    assert connection_attempts == []


def test_a_local_plan_check_in_a_linked_project_runs_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, connection_attempts: list[str]
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", linked=True))
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
    argv = ["iac", "check", "--local", "--stage", "plan", "--plan", str(PLAN), "--out", str(tmp_path / "out")]
    result = runner.invoke(app, argv)
    assert connection_attempts == []
    assert result.exit_code in ALLOWED_CODES, result.output


def test_a_local_image_check_in_a_linked_project_runs_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, connection_attempts: list[str]
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project", *STARTERS, linked=True))
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
    argv = ["image", "check", "--local", "--stage", "plan", *BUILD, "--out", str(tmp_path / "out")]
    result = runner.invoke(app, argv)
    assert connection_attempts == []
    assert result.exit_code in ALLOWED_CODES, result.output


def test_a_local_image_scan_in_a_linked_project_in_a_push_job_runs_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, connection_attempts: list[str]
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project", *STARTERS, linked=True))
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    github_event(tmp_path, monkeypatch, {})
    argv = [
        "image",
        "scan",
        "--local",
        "--image",
        SCANNED_IMAGE,
        "--scanner",
        "grype",
        "--scanner-report",
        str(SCAN_REPORTS / "osrelease_only_grype.json"),
        "--out",
        str(tmp_path / "out"),
    ]
    result = runner.invoke(app, argv)
    assert connection_attempts == []
    assert result.exit_code in ALLOWED_CODES, result.output


def test_a_local_image_check_that_reads_scans_runs_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, connection_attempts: list[str]
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project", *STARTERS, linked=True))
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
    report = Path(str(VECTORS / "scanner_reports" / "image" / "given" / "osrelease_only_grype.json"))
    argv = [
        "image",
        "check",
        "--local",
        "--stage",
        "plan",
        *BUILD,
        "--scanner",
        "grype",
        "--scanner-report",
        str(report),
    ]
    result = runner.invoke(app, [*argv, "--out", str(tmp_path / "out")])
    assert connection_attempts == []
    assert result.exit_code in ALLOWED_CODES, result.output


def _registered(typer_app: typer.Typer, prefix: str = "") -> set[str]:
    names = {f"{prefix}{c.name or c.callback.__name__}".strip() for c in typer_app.registered_commands if c.callback}
    for group in typer_app.registered_groups:
        names |= _registered(group.typer_instance, f"{prefix}{group.name} ")
    return names


def test_every_registered_command_is_classified() -> None:
    """A new command is either proven offline here or named as one that may connect."""
    assert _registered(app) == (set(OFFLINE) - {"--version"}) | NETWORK


def test_no_command_imports_keyring_outside_cloud() -> None:
    package = Path(__file__).resolve().parent.parent / "iltero"
    offenders = [
        str(path.relative_to(package))
        for path in package.rglob("*.py")
        if "cloud" not in path.parts and "keyring" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []


def test_nothing_is_written_under_the_working_directory(out_dir: Path) -> None:
    project = Path.cwd()
    before = {p.relative_to(project) for p in project.rglob("*")}
    runner.invoke(app, ["doctor", "--format", "json"])
    runner.invoke(app, ["environment", "detect", "--current-git-ref", "main"])
    runner.invoke(app, ["iac", "check", "--stage", "plan", "--plan", str(PLAN), "--out", str(out_dir)])
    runner.invoke(app, ["record", "build", "--out", str(out_dir), "--allow-missing-stages"])
    after = {p.relative_to(project) for p in project.rglob("*")}
    assert after == before


def test_an_image_statement_in_an_unlinked_project_exits_2_without_a_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, connection_attempts: list[str]
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "unlinked"))
    result = runner.invoke(app, ["image", "statement", "--out", str(tmp_path / "out")])
    assert connection_attempts == []
    assert isinstance(result.exception, IlteroError)
    assert result.exception.code == 2


def test_an_image_admission_check_runs_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, connection_attempts: list[str]
) -> None:
    # The signing keys file does not list the key that signed the sample statement, so the image is not admitted (1).
    trust_keys(monkeypatch, {})
    result = runner.invoke(app, case_argv(CASES[ADMITTED], tmp_path))
    assert connection_attempts == []
    assert result.exit_code == 1, result.output
