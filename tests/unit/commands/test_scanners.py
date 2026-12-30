"""``iltero scanners install``: the pinned scanners in the cache, and the cache folders it refuses."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.cloud.download import Downloader
from iltero.commands import scanners
from iltero.core.exit_codes import ExitCode

IAC_PLAN = ("--change-type", "iac", "--stage", "plan")

_TRIVY = InstalledScanner(
    tool="trivy",
    version="0.76.2",
    digest="a" * 64,
    platform="linux-x86_64",
    python_version=None,
    program=Path("trivy"),
    program_sha256="a" * 64,
    run_values={},
    run_file_names={},
    exit_codes_when_ran=frozenset({0}),
)


def _install(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["iltero", "scanners", "install", *argv])
    code = cli._run()
    return code, capsys.readouterr().out


@dataclass
class Installs:
    """What each install of a test was given: its cache folder and the scanners it was asked for, in order."""

    cache_dirs: list[Path] = field(default_factory=list)
    tools: list[tuple[str, ...]] = field(default_factory=list)


@pytest.fixture
def installs(monkeypatch: pytest.MonkeyPatch) -> Installs:
    """Stands in for the network: records what each install was given."""
    seen = Installs()

    def install(downloader: Downloader, cache_dir: Path, tools: Iterable[str]) -> tuple[InstalledScanner, ...]:
        seen.cache_dirs.append(cache_dir)
        seen.tools.append(tuple(tools))
        return tuple(replace(_TRIVY, tool=tool) for tool in tools)

    monkeypatch.setattr(scanners, "install_pinned_scanners", install)
    return seen


@pytest.fixture
def installed(installs: Installs) -> list[Path]:
    """The cache folder each install of the test was given."""
    return installs.cache_dirs


@pytest.fixture
def outside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A git repository, run from a folder inside it, and a folder outside it for the cache."""
    tree = tmp_path / "tree"
    (tree / ".git").mkdir(parents=True)
    (tree / "infra").mkdir()
    monkeypatch.chdir(tree / "infra")
    return tmp_path


def test_the_install_creates_the_cache_folder_the_setting_names(
    outside: Path, installed: list[Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ILTERO_CACHE_DIR", str(outside / "cache"))
    code, out = _install(monkeypatch, capsys, *IAC_PLAN, "--format", "json")
    assert code == ExitCode.OK and installed == [outside.resolve() / "cache"]
    assert [s["tool"] for s in json.loads(out)["scanners"]] == ["checkov", "trivy"]
    assert (outside / "cache").is_dir()


def test_the_output_names_no_digest(
    outside: Path, installed: list[Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ILTERO_CACHE_DIR", str(outside / "cache"))
    code, out = _install(monkeypatch, capsys, *IAC_PLAN)
    assert code == ExitCode.OK and "trivy 0.76.2" in out and "a" * 64 not in out


def test_a_cache_folder_inside_the_repository_exits_2_from_any_folder_of_it(
    outside: Path, installed: list[Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The cache sits beside the folder the command runs in, but inside the same repository."""
    monkeypatch.setenv("ILTERO_CACHE_DIR", "../.cache")
    code, _ = _install(monkeypatch, capsys, *IAC_PLAN)
    assert code == ExitCode.USAGE_ERROR and installed == []


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows")
def test_a_cache_folder_that_is_a_link_exits_9(
    outside: Path, installed: list[Path], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (outside / "elsewhere").mkdir(mode=0o700)
    (outside / "cache").symlink_to(outside / "elsewhere", target_is_directory=True)
    monkeypatch.setenv("ILTERO_CACHE_DIR", str(outside / "cache"))
    code, _ = _install(monkeypatch, capsys, *IAC_PLAN)
    assert code == ExitCode.INTEGRITY_FAILED and installed == []


def _run(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str
) -> tuple[int, str]:
    monkeypatch.setenv("ILTERO_CACHE_DIR", str(outside / "cache"))
    monkeypatch.setattr(sys, "argv", ["iltero", "scanners", "install", *argv])
    code = cli._run()
    captured = capsys.readouterr()
    return code, captured.out + captured.err


def test_the_iac_plan_stage_installs_exactly_checkov_and_trivy(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output = _run(installs, outside, monkeypatch, capsys, *IAC_PLAN)
    assert code == ExitCode.OK, output
    assert installs.tools == [("checkov", "trivy")]


@pytest.mark.parametrize("stage", ["pre_deploy", "post_deploy", "post_verify"])
def test_an_iac_deploy_stage_installs_nothing_and_exits_0(
    stage: str, installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output = _run(installs, outside, monkeypatch, capsys, "--change-type", "iac", "--stage", stage)
    assert code == ExitCode.OK, output
    assert installs.tools == [] and "runs no pinned scanner at the" in output and "installs nothing" in output


def test_the_image_plan_stage_installs_exactly_grype_and_trivy(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output = _run(installs, outside, monkeypatch, capsys, "--change-type", "image", "--stage", "plan")
    assert code == ExitCode.OK, output
    assert installs.tools == [("grype", "trivy")]


@pytest.mark.parametrize("stage", ["pre_deploy", "post_deploy", "post_verify"])
def test_an_image_deploy_stage_installs_nothing_and_exits_0(
    stage: str, installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output = _run(installs, outside, monkeypatch, capsys, "--change-type", "image", "--stage", stage)
    assert code == ExitCode.OK, output
    assert installs.tools == [] and "runs no pinned scanner at the" in output and "installs nothing" in output


def test_an_unknown_change_type_is_a_usage_error(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output = _run(installs, outside, monkeypatch, capsys, "--change-type", "vm", "--stage", "plan")
    assert code == ExitCode.USAGE_ERROR and "vm" in output
    assert installs.tools == []


def test_an_unknown_stage_is_a_usage_error(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output = _run(installs, outside, monkeypatch, capsys, "--change-type", "iac", "--stage", "later")
    assert code == ExitCode.USAGE_ERROR and "later" in output
    assert installs.tools == []


def test_a_stage_the_change_type_does_not_have_is_a_usage_error(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _ = _run(installs, outside, monkeypatch, capsys, "--change-type", "image", "--stage", "runtime")
    assert code == ExitCode.USAGE_ERROR and installs.tools == []


@pytest.mark.parametrize("argv", [(), ("--change-type", "iac"), ("--stage", "plan")])
def test_a_missing_option_is_a_usage_error(
    argv: tuple[str, ...],
    installs: Installs,
    outside: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _ = _run(installs, outside, monkeypatch, capsys, *argv)
    assert code == ExitCode.USAGE_ERROR and installs.tools == []


def test_the_scanner_option_is_gone(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _ = _run(installs, outside, monkeypatch, capsys, *IAC_PLAN, "--scanner", "trivy")
    assert code == ExitCode.USAGE_ERROR and installs.tools == []


def test_a_stage_that_installs_nothing_exits_0_even_when_the_cache_folder_is_unusable(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("ILTERO_CACHE_DIR", "../.cache")
    monkeypatch.setattr(sys, "argv", ["iltero", "scanners", "install", "--change-type", "iac", "--stage", "pre_deploy"])
    assert cli._run() == ExitCode.OK
    assert installs.cache_dirs == [] and not (outside / "tree" / ".cache").exists()


def test_a_stage_that_installs_nothing_prints_an_empty_list_as_json(
    installs: Installs, outside: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, output = _run(
        installs, outside, monkeypatch, capsys, "--change-type", "image", "--stage", "pre_deploy", "--format", "json"
    )
    assert code == ExitCode.OK and json.loads(output)["scanners"] == []
