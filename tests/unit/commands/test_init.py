"""``iltero init`` from the command line."""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

from iltero import cli
from iltero.config.load import CONFIG_DIR, CONFIG_FILE
from iltero.core.exit_codes import ExitCode

Run = Callable[..., tuple[int, str]]


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> Run:
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))

    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def test_init_writes_the_values_it_was_passed(run: Run, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    code, output = run(
        "init", "--assertions", "rules", "--environment", "production", "--git-ref", "branch:main",
        "--project-dir", str(project),
    )  # fmt: skip
    assert code == ExitCode.OK, output
    written = yaml.safe_load((project / CONFIG_DIR / CONFIG_FILE).read_text(encoding="utf-8"))
    assert written["assertions"]["paths"] == ["rules"]
    assert "platform" not in written


def test_init_will_not_overwrite_a_configuration(run: Run, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    argv = ["init", "--assertions", "rules", "--environment", "production", "--git-ref", "branch:main",
            "--project-dir", str(project)]  # fmt: skip
    run(*argv)
    code, output = run(*argv)
    assert code == ExitCode.USAGE_ERROR and "already exists" in output


def test_init_refuses_a_ref_it_cannot_read(run: Run, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    code, output = run(
        "init",
        "--assertions",
        "rules",
        "--environment",
        "production",
        "--git-ref",
        "main",
        "--project-dir",
        str(project),
    )
    assert code == ExitCode.USAGE_ERROR and "--git-ref" in output


def test_init_says_what_it_wrote_and_which_rules(run: Run, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    _, output = run(
        "init", "--assertions", "rules", "--environment", "production", "--git-ref", "branch:main",
        "--project-dir", str(project),
    )  # fmt: skip
    written = yaml.safe_load((project / CONFIG_DIR / CONFIG_FILE).read_text(encoding="utf-8"))
    assert written["assertions"] == {
        "paths": ["rules"],
        "include_starter_assertions": False,
        "custom_policies": [],
        "scanner_check_mapping": None,
        "iac_scanner_requirements": [],
        "image_scanner_requirements": [],
        "local_exceptions": None,
        "values_known_after_deployment": "postpone",
    }
    assert written["environments"] == {"production": {"git_ref": {"type": "branch", "name": "main"}}}
    assert "production" in output


def test_init_with_starter_writes_a_project_that_checks_the_starter_assertions(run: Run, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    code, output = run(
        "init",
        "--include-starter-assertions",
        "--environment",
        "production",
        "--git-ref",
        "branch:main",
        "--project-dir",
        str(project),
    )
    assert code == ExitCode.OK, output
    written = yaml.safe_load((project / CONFIG_DIR / CONFIG_FILE).read_text(encoding="utf-8"))
    assert written["assertions"] == {
        "paths": [],
        "include_starter_assertions": True,
        "custom_policies": [],
        "scanner_check_mapping": None,
        "iac_scanner_requirements": [],
        "image_scanner_requirements": [],
        "local_exceptions": None,
        "values_known_after_deployment": "postpone",
    }
    assert "Starter assertions: checked" in output


def _init(run: Run, tmp_path: Path, *extra: str) -> tuple[int, str, list[str]]:
    """Run ``init`` in a fresh project with ``extra``; return the code, the output and the stages left out."""
    project = tmp_path / "project"
    project.mkdir()
    base = ("init", "--assertions", "rules", "--environment", "production", "--git-ref", "branch:main")
    code, output = run(*base, *extra, "--project-dir", str(project))
    path = project / CONFIG_DIR / CONFIG_FILE
    left_out = yaml.safe_load(path.read_text(encoding="utf-8"))["stages"]["out_of_scope"] if path.exists() else []
    return code, output, left_out


def test_a_new_project_leaves_post_verify_out_and_says_how_to_add_it(run: Run, tmp_path: Path) -> None:
    code, output, left_out = _init(run, tmp_path)
    assert code == ExitCode.OK, output
    assert left_out == ["post_verify"]
    assert "remove it from stages.out_of_scope" in output


def test_a_project_that_reads_its_resources_back_expects_post_verify(run: Run, tmp_path: Path) -> None:
    code, output, left_out = _init(run, tmp_path, "--expect-post-verify")
    assert code == ExitCode.OK, output
    assert left_out == [] and "remove it from" not in output


def test_init_writes_the_iac_tool_it_is_given(run: Run, tmp_path: Path) -> None:
    code, output, _ = _init(run, tmp_path, "--iac-tool", "terraform")
    written = yaml.safe_load((tmp_path / "project" / CONFIG_DIR / CONFIG_FILE).read_text(encoding="utf-8"))
    assert code == ExitCode.OK and written["iac_tool"] == "terraform" and "IaC tool: terraform" in output


def test_a_project_init_is_not_told_an_iac_tool_for_checks_no_iac_change(run: Run, tmp_path: Path) -> None:
    """A project that checks only images names no IaC tool, so init writes none rather than a default."""
    code, output, _ = _init(run, tmp_path)
    written = yaml.safe_load((tmp_path / "project" / CONFIG_DIR / CONFIG_FILE).read_text(encoding="utf-8"))
    assert code == ExitCode.OK and "iac_tool" not in written
    assert "IaC tool: none, so the project checks no IaC change" in output


def test_init_refuses_an_iac_tool_this_version_cannot_read(run: Run, tmp_path: Path) -> None:
    code, output, _ = _init(run, tmp_path, "--iac-tool", "pulumi")
    assert code == ExitCode.USAGE_ERROR and "--iac-tool pulumi is not supported. Use terraform." in output
    assert not (tmp_path / "project" / CONFIG_DIR / CONFIG_FILE).exists()


def test_the_removed_out_of_scope_option_is_a_usage_error(run: Run, tmp_path: Path) -> None:
    """A project leaves out post_verify by not passing --expect-post-verify, and edits stages.out_of_scope later."""
    code, _, left_out = _init(run, tmp_path, "--out-of-scope", "post_verify")
    assert code == ExitCode.USAGE_ERROR and left_out == []
