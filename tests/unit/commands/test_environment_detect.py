"""``iltero environment detect``: exit codes 0/3/2, the name alone on stdout, diagnostics on stderr."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from iltero.cli import app

runner = CliRunner()

CONFIG = """\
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
  prod: {git_ref: {type: branch, name: main}}
  rel: {git_ref: {type: tag, name: v1}}
  feature: {git_ref: {type: pattern, name: "feature/.*"}}
stages: {out_of_scope: []}
"""

_GITHUB = ("GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_REF", "GITHUB_BASE_REF", "GITHUB_OUTPUT")


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _GITHUB:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    (root / ".iltero").mkdir(parents=True)
    (root / ".iltero" / "config.yml").write_text(CONFIG, encoding="utf-8")
    monkeypatch.chdir(root)
    return root


def _detect(*args: str) -> tuple[int, str, str]:
    result = runner.invoke(app, ["environment", "detect", *args])
    return result.exit_code, result.stdout, result.stderr


class TestExitCodes:
    def test_match_prints_the_name_alone_on_stdout(self, repo: Path) -> None:
        code, out, err = _detect("--current-git-ref", "refs/heads/main")
        assert (code, out.strip(), err) == (0, "prod", "")

    def test_bare_ref_matches_either_kind(self, repo: Path) -> None:
        assert _detect("--current-git-ref", "main")[0] == 0
        assert _detect("--current-git-ref", "v1")[1].strip() == "rel"

    def test_a_tag_does_not_select_a_branch_environment(self, repo: Path) -> None:
        code, out, err = _detect("--current-git-ref", "refs/tags/main")
        assert code == 3 and out.strip() == "" and "tag ref 'main'" in err

    def test_pattern_match(self, repo: Path) -> None:
        assert _detect("--current-git-ref", "refs/heads/feature/x")[1].strip() == "feature"

    def test_no_match_exits_3_with_empty_stdout(self, repo: Path) -> None:
        code, out, err = _detect("--current-git-ref", "refs/heads/develop")
        assert code == 3 and out.strip() == "" and "No environment" in err

    def test_a_ref_that_maps_to_several_environments_exits_2_and_names_them(self, repo: Path) -> None:
        """A branch that promotes a change maps to each environment; detect never guesses which one."""
        promoting = CONFIG.replace(
            "  prod: {git_ref: {type: branch, name: main}}",
            "  staging: {git_ref: {type: branch, name: main}}\n  prod: {git_ref: {type: branch, name: main}}",
        )
        (repo / ".iltero" / "config.yml").write_text(promoting, encoding="utf-8")
        code, out, err = _detect("--current-git-ref", "refs/heads/main")
        assert code == 2 and out.strip() == "" and "several environments: staging, prod" in err
        assert "does not choose between them" in err and "--environment" not in err
        assert _detect("--current-git-ref", "refs/heads/feature/x")[1].strip() == "feature"

    def test_an_environment_name_with_a_newline_is_refused_before_any_output(
        self, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (repo / ".iltero" / "config.yml").write_text(CONFIG.replace("  prod:", '  "prod\\n::x":'))
        output = tmp_path / "out.txt"
        monkeypatch.setenv("GITHUB_OUTPUT", str(output))
        code, out, _ = _detect("--current-git-ref", "main", "--format", "github-actions")
        assert code == 2 and out.strip() == "" and not output.exists()

    def test_json_format_carries_the_rule_the_ref_and_the_config(self, repo: Path) -> None:
        code, out, _ = _detect("--current-git-ref", "refs/heads/main", "--format", "json")
        assert code == 0
        report = json.loads(out)
        assert report["environment"] == "prod"
        assert report["rule"] == {"type": "branch", "name": "main"}
        assert report["current_git_ref"] == {"name": "main", "type": "branch", "source": "override"}
        assert report["config"]["path"] == ".iltero/config.yml" and report["config"]["digest"].startswith("sha256:")

    def test_no_config_exits_2(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        monkeypatch.chdir(empty)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        code, out, err = _detect("--current-git-ref", "main")
        assert code == 2 and out.strip() == "" and "--config" in err

    def test_malformed_config_exits_2_naming_the_key(self, repo: Path) -> None:
        (repo / ".iltero" / "config.yml").write_text(CONFIG.replace("type: branch", "type: release"))
        code, _, err = _detect("--current-git-ref", "main")
        assert code == 2 and "environments.prod.git_ref.type" in err

    def test_undeterminable_ref_exits_2(self, repo: Path) -> None:
        code, out, err = _detect()
        assert code == 2 and out.strip() == "" and "--current-git-ref" in err

    def test_an_unportable_ref_exits_2(self, repo: Path) -> None:
        code, _, err = _detect("--current-git-ref", "main\n::error::x")
        assert code == 2
        assert not any(line.lstrip().startswith("::") for line in err.splitlines())

    def test_explicit_config_path(self, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        assert _detect("--config", str(repo / ".iltero" / "config.yml"), "--current-git-ref", "main")[0] == 0

    def test_explicit_config_must_be_the_standard_layout(self, repo: Path) -> None:
        other = repo / "iltero.yml"
        other.write_text(CONFIG)
        code, _, err = _detect("--config", str(other), "--current-git-ref", "main")
        assert code == 2 and ".iltero/config.yml" in err


class TestGitHubEnvironment:
    def test_variables_are_read_only_under_github_actions(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
        monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
        assert _detect()[0] == 2
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        assert _detect()[1].strip() == "prod"

    def test_pull_request_uses_the_base_branch(self, repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
        monkeypatch.setenv("GITHUB_REF", "refs/pull/7/merge")
        monkeypatch.setenv("GITHUB_BASE_REF", "main")
        assert _detect()[1].strip() == "prod"


class TestGitHubOutput:
    def test_appends_environment_to_github_output(
        self, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        output = tmp_path / "out.txt"
        monkeypatch.setenv("GITHUB_OUTPUT", str(output))
        code, out, _ = _detect("--current-git-ref", "main", "--format", "github-actions")
        assert code == 0 and out.strip() == ""
        assert output.read_text() == "environment=prod\n"
        if sys.platform != "win32":
            assert stat.S_IMODE(output.stat().st_mode) == 0o600

    def test_appends_after_existing_lines(self, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        output = tmp_path / "out.txt"
        output.write_text("other=1\n")
        monkeypatch.setenv("GITHUB_OUTPUT", str(output))
        _detect("--current-git-ref", "main", "--format", "github-actions")
        assert output.read_text() == "other=1\nenvironment=prod\n"

    def test_github_actions_format_without_the_variable_exits_2(self, repo: Path) -> None:
        code, _, err = _detect("--current-git-ref", "main", "--format", "github-actions")
        assert (
            code == 2 and "--format github-actions works only in GitHub Actions, and $GITHUB_OUTPUT is not set." in err
        )

    def test_an_unwritable_output_exits_2_not_7(
        self, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "missing" / "out.txt"))
        code, _, err = _detect("--current-git-ref", "main", "--format", "github-actions")
        assert code == 2 and "cannot append" in err

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks")
    def test_a_symlinked_output_is_refused(self, repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        target = tmp_path / "real.txt"
        target.write_text("")
        link = tmp_path / "out.txt"
        link.symlink_to(target)
        monkeypatch.setenv("GITHUB_OUTPUT", str(link))
        code, _, _ = _detect("--current-git-ref", "main", "--format", "github-actions")
        assert code == 2 and target.read_text() == ""
